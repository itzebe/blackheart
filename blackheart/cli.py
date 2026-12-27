"""BLACKHEART command-line interface.

Subcommands:
    tools verify                      -> verify the toolchain and write the registry
    objectives --profile FILE         -> generate attacker objectives from a profile
    chains --profile FILE             -> generate attack chains
    targets                           -> list executable invariant-engine targets
    fuzz --target NAME                -> run the stateful invariant engine
    reproduce --target ... --seed N   -> reproduce a specific failing sequence
    differential                      -> run every vulnerable/guarded pair and assert the contrast
    campaign --profile FILE --authz F -> run the authorization-gated attack loop
    verify --finding FILE --ctx FILE  -> run independent verification on a finding
    doctrine [--json|--prompt|--phase KEY] -> the operational doctrine (identity, lifecycle, gates)
    findings ...                      -> persistent findings repository (document/search/verify/export)
    cloud doctor|connect|status|execute|artifacts -> run work on the InstaBox machine

The CLI never fabricates output: every value it prints comes from a real call.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import fields
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .authz import authorize_active_testing
from .campaign import Campaign
from .chains import generate_chains
from .evidence import EvidenceStore
from .invariants import FuzzConfig, StatefulFuzzer
from .models import (
    AttackStep,
    AuthorizationRecord,
    Classification,
    Finding,
)
from .objectives import TargetProfile, generate_objectives
from .intelligence.providers import DEFAULT_ORDER
from .report import is_submission_ready, write_report
from .tools import ToolRegistry
from .verify import IndependentVerifier, VerificationContext


def _load_profile(path: str) -> TargetProfile:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return TargetProfile(**data)


def _engine_options(raw: str) -> dict:
    """``--options`` as a JSON file path **or** inline JSON.

    Inline JSON is what an operator types for one extra knob, and reading it as a
    path failed with a bare FileNotFoundError naming the JSON. A missing file is
    still an error, but a clear one.
    """
    text = (raw or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"--options is not valid JSON: {exc}") from None
        if not isinstance(parsed, dict):
            raise SystemExit("--options must be a JSON object")
        return parsed
    path = Path(text)
    if not path.is_file():
        raise SystemExit(f"--options file not found: {path}")
    parsed = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise SystemExit(f"--options file must contain a JSON object: {path}")
    return parsed


def _load_authz(path: str) -> AuthorizationRecord:
    return AuthorizationRecord.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def _make_target(name: str):
    from .invariants.registry import make_target

    return make_target(name)


def _target_choices() -> list[str]:
    from .invariants.registry import available_targets

    return available_targets()


def _corpus_choices() -> list[str]:
    from .discovery.corpus import modelled_cases

    return [case.case_id for case in modelled_cases()]


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def _fixture_command(fn):
    """Run a CLI command that executes the repository's *own* fixtures.

    Commands that take a target from the repository's target registry, fixture
    pairs or corpus are engine executions too, so they run under the repository
    self-test record -- a record that passes the same gate and is bound to this
    repository. A command that accepts an arbitrary target is *not* decorated: it
    takes ``--compatibility`` and validates the record against that target.
    """
    import functools as _functools

    @_functools.wraps(fn)
    def wrapper(args: argparse.Namespace) -> int:
        from .toolchain.enforce import CompatibilityError, self_test_authority

        name = (getattr(args, "target", None) or getattr(args, "app", None)
                or getattr(args, "case", None) or getattr(args, "asset", None)
                or "repository self-test")
        try:
            with self_test_authority(str(name)):
                return fn(args)
        except CompatibilityError as exc:
            print(str(exc), file=sys.stderr)
            return 2

    return wrapper


def cmd_siblings(args: argparse.Namespace) -> int:
    from blackheart.ingest.guard_asymmetry import scan_tree, scan_vyper_tree

    if not os.path.exists(args.root):
        print(f"siblings: {args.root} does not exist", file=sys.stderr)
        return 2
    leads = scan_tree(args.root) + scan_vyper_tree(args.root)
    if args.json:
        print(json.dumps({"root": args.root, "leads": [lead.to_dict() for lead in leads]},
                         indent=2))
    else:
        if not leads:
            print(f"no sibling access-control asymmetry in {args.root} "
                  f"(a lead generator, not a safety proof)")
        for lead in leads:
            print(lead.render())
    return 0


def cmd_selector_clash(args: argparse.Namespace) -> int:
    from blackheart.ingest.selector_clash import scan_tree

    if not os.path.exists(args.root):
        print(f"selector-clash: {args.root} does not exist", file=sys.stderr)
        return 2
    report = scan_tree(args.root)
    if args.json:
        print(json.dumps({
            "root": report.root,
            "functions_read": report.functions_read,
            "complete": report.complete,
            "skipped": report.skipped,
            "clashes": [{"selector": c.hex, "first": c.first, "second": c.second,
                         "contracts": list(c.contracts)} for c in report.clashes],
        }, indent=2))
    else:
        print(report.render())
    # Fail closed: a signature whose selector was not computed was not checked.
    return 0 if report.complete else 2


def cmd_tools_verify(args: argparse.Namespace) -> int:
    reg = ToolRegistry(args.out)
    records = reg.verify_all()
    summary = reg.summary(records)
    print(json.dumps({"registry": str(args.out), "summary": summary}, indent=2))
    for r in records:
        print(f"  {r.name:12} {r.status:18} {r.version:14} {r.notes}")
    # Fail closed: a tool that is missing or unusable is not "clean". The exit
    # code is what CI and install.sh read, so a warning alone let a host with
    # half its scanners absent report success.
    from .tools import LICENCE_GATED_INSTALL

    bad = [r.name for r in records if r.status in ("missing", "unsupported")]
    # A licence-gated tool (`tools.LICENCE_GATED_INSTALL`) cannot be installed by
    # this repository at all, because no script here may accept a licence on the
    # operator's behalf. Its absence is *declared* -- with the exact manual step
    # printed -- rather than a broken install, so it does not fail the command
    # unless `--strict` is asked for. Nothing else is ever exempt: an ordinary
    # scanner that is absent still exits 1.
    gated = [name for name in bad if name in LICENCE_GATED_INSTALL]
    for name in gated:
        print(f"\nlicence-gated (declared, not a broken install): {name}\n"
              f"  {LICENCE_GATED_INSTALL[name]}", file=sys.stderr)
    if not getattr(args, "strict", False):
        bad = [name for name in bad if name not in LICENCE_GATED_INSTALL]
    if bad:
        print(f"\nWARNING: tools not usable: {', '.join(bad)}", file=sys.stderr)
        return 1
    return 0


def cmd_tools_install(args: argparse.Namespace) -> int:
    """Install a tool (or every missing registry tool) through its recipe."""
    import os

    from .toolchain.ensure import ensure_tool

    if getattr(args, "allow_remote_installer", False):
        os.environ["BLACKHEART_ALLOW_REMOTE_INSTALLER"] = "1"

    wanted = list(args.tools)
    if not wanted:
        from .tools import ToolRegistry
        from .engines.solidity.base import resolve_tool

        # Every registered tool -- the engines, the recon/web/API layer and the
        # source scanners alike -- so one command self-provisions the whole
        # toolchain through official package managers (go/pip/npm/cargo/apt) and
        # the pinned engine manifest. A tool with no safe recipe is reported with
        # its reason, never silently reported as installed.
        #
        # clippy/rustfmt are rustup *components* (`cargo clippy`, `cargo fmt`),
        # not standalone binaries resolve_tool can find by bare name; the tool
        # chain brings them and `tools verify` checks them via `cargo ...`.
        _components = {"clippy", "rustfmt"}
        wanted = [spec.name for spec in ToolRegistry.specs()
                  if spec.name not in _components and resolve_tool(spec.name) is None]
    if not wanted:
        print("every registered tool is already installed")
        return 0
    failures = 0
    for tool in wanted:
        report = ensure_tool(tool, install=args.install)
        state = ("installed" if report.get("installed") else
                 "present" if report["present"] else "unavailable")
        print(f"  {tool:14} {state:12} {report['binary'] or ''}")
        if not report["present"]:
            failures += 1
            print(f"                 {report['reason']}")
    return 0 if failures == 0 else 2


def cmd_tools_provision(args: argparse.Namespace) -> int:
    from .toolchain.provision import apply_provision, plan_provision

    plan = plan_provision(args.source)
    result = apply_provision(plan, install=args.install)
    if args.json:
        print(json.dumps({"plan": plan.to_dict(), "result": result}, indent=2))
    else:
        print(f"provision {plan.status}: {plan.source}  languages={plan.languages}")
        for s in plan.steps:
            mark = "OK" if s.installed else ("-" if s.installed is None else "MISSING")
            kind = s.spec.kind if s.spec else "manual"
            print(f"  {mark:7} {s.tool or '?':24} {s.language:20} {kind}")
        if result["commands"]:
            print("\nmissing (install with --install, or by hand):")
            for c in result["commands"]:
                print(f"  [{c['kind']}] {c['command']}")
        for note in plan.notes:
            print(f"note: {note}")
    return 0 if plan.status == "READY" else 2


def cmd_tools_run(args: argparse.Namespace) -> int:
    """Drive a live tool against an AUTHORIZED asset and record the result.

    The tool never starts unless the asset is AUTHORIZED under a verified
    authorization record -- the gate is enforced by the adapter, not here. The run
    (command, output, parsed findings) is written to the evidence store so it can
    be attached to a finding.
    """
    from .evidence import EvidenceStore
    from .scope import load_record
    from .tools.adapters import ADAPTERS, adapter_for

    spec = adapter_for(args.tool)
    if spec is None:
        print(f"unknown tool adapter {args.tool!r}; known: {', '.join(sorted(ADAPTERS))}",
              file=sys.stderr)
        return 2

    try:
        record = load_record(args.authorization)
    except (OSError, ValueError) as exc:
        print(f"no readable authorization record at {args.authorization!r}: {exc}", file=sys.stderr)
        return 2

    kwargs: dict = {"record": record, "asset": args.asset or ""}
    if spec.requires_wordlist:
        if not args.wordlist:
            print(f"{args.tool} requires --wordlist", file=sys.stderr)
            return 2
        run = spec.fn(args.target, args.wordlist, **kwargs)
    else:
        run = spec.fn(args.target, **kwargs)

    payload = run.to_dict()
    store = EvidenceStore(Path(args.evidence_dir))
    ev = store.put_json(payload, kind=f"tool-run-{args.tool}",
                        description=f"{args.tool} run on {getattr(args, 'asset', '')}",
                        metadata={"media_type": "application/json"})
    print(json.dumps({
        "tool": run.tool, "target": run.target, "available": run.available,
        "authorized": run.authorized, "findings": len(run.findings),
        "evidence_id": ev.evidence_id, "reason": run.reason,
        "parse_notes": run.parse_notes,
    }, indent=2))
    for f in run.findings:
        print(f"  [{f.severity:8}] {f.kind:24} {f.target} {f.detail}")
    if not run.available:
        print(f"\nNOTE: {run.reason}; no scan was performed", file=sys.stderr)
        return 3
    return 0


def cmd_objectives(args: argparse.Namespace) -> int:
    profile = _load_profile(args.profile)
    objectives = generate_objectives(profile)
    if args.out:
        Path(args.out).write_text(
            json.dumps([o.to_dict() for o in objectives], indent=2), encoding="utf-8"
        )
    for o in objectives:
        print(f"[{o.priority:3}] {o.obj_id:45} {o.title}")
    print(f"\n{len(objectives)} objectives generated")
    return 0


def cmd_chains(args: argparse.Namespace) -> int:
    profile = _load_profile(args.profile)
    objectives = generate_objectives(profile)
    all_chains = []
    for o in objectives:
        all_chains.extend(generate_chains(o, profile.kind))
    if args.out:
        Path(args.out).write_text(
            json.dumps([c.to_dict() for c in all_chains], indent=2), encoding="utf-8"
        )
    for c in all_chains:
        print(f"[{c.priority:3}] {c.chain_id:55} {c.title}")
    print(f"\n{len(all_chains)} attack chains generated")
    return 0


@_fixture_command
def cmd_fuzz(args: argparse.Namespace) -> int:
    target = _make_target(args.target)
    strategy = getattr(args, "strategy", "random")
    if strategy == "corpus":
        from .fuzz import CorpusConfig, CoverageGuidedFuzzer

        cfg = CorpusConfig(seed=args.seed, max_sequences=args.runs,
                           max_steps=args.steps)
        report = CoverageGuidedFuzzer(target, cfg).run()
        payload = report.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"target={target.name} strategy=corpus sequences={report.sequences_executed} "
              f"seed={args.seed} coverage={report.coverage_buckets} corpus={report.corpus_size}")
        print(f"invariant failures found: {len(report.failures)}")
        for f, at in zip(report.failures, report.detection_at):
            print(f"  - {f.inv_id}: found_at_sequence={at} minimal_len={len(f.minimal_sequence)} "
                  f"reproducible={f.reproducible} attacker_reachable={f.reachable_by_attacker}")
        for acct in report.economic:
            print(f"    economic: attacker_profit={acct['attacker_profit']} "
                  f"victim_loss={acct['victim_loss']} repeatable={acct['repeatable']}")
        return 0

    cfg = FuzzConfig(runs=args.runs, steps_per_run=args.steps, seed=args.seed)
    report = StatefulFuzzer(target, cfg).run()
    payload = report.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"target={target.name} strategy=random runs={report.runs} "
          f"steps={report.steps_per_run} seed={report.base_seed}")
    print(f"invariant failures found: {len(report.failures)}")
    for f in report.failures:
        print(f"  - {f.inv_id}: seed={f.seed} minimal_len={len(f.minimal_sequence)} "
              f"reproducible={f.reproducible} attacker_reachable={f.reachable_by_attacker}")
    if report.unevaluable:
        print(f"WARNING: {len(report.unevaluable)} invariant(s) could not be evaluated "
              f"({', '.join(report.unevaluable)}); this run cannot be called clean",
              file=sys.stderr)
    return 0


@_fixture_command
def cmd_fuzz_bench(args: argparse.Namespace) -> int:
    """Coverage-guided vs random ablation over the hard/deep fixtures."""
    from .fuzz.benchmark import run_fuzz_benchmark

    report = run_fuzz_benchmark(budget=args.budget, seed=args.seed, max_steps=args.steps)
    payload = report.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload["summary"], indent=2))
    for case in payload["cases"]:
        print(f"  {case['case_id']}: corpus={case['corpus']['detected']} "
              f"(at {case['corpus']['seqs_to_detect']}) "
              f"random={case['random']['detected']} "
              f"corpus_fp={case['corpus']['false_positive']} "
              f"random_fp={case['random']['false_positive']}")
    return 0


@_fixture_command
def cmd_reproduce(args: argparse.Namespace) -> int:
    from .invariants.engine import run_sequence

    target = _make_target(args.target)
    cfg = FuzzConfig(runs=args.runs, steps_per_run=args.steps, seed=args.seed)
    report = StatefulFuzzer(target, cfg).run()
    match = [f for f in report.failures if f.inv_id == args.invariant]
    if not match:
        print(f"no failure for invariant '{args.invariant}' in seed range "
              f"{args.seed}..{args.seed + args.runs - 1}", file=sys.stderr)
        return 1
    failure = match[0]
    seq = failure.minimal_sequence
    result = run_sequence(target, seq)
    print(json.dumps({
        "invariant": failure.inv_id,
        "seed": failure.seed,
        "minimal_sequence": [s.to_dict() for s in seq],
        "reproduced": failure.inv_id in result.violated,
        "observed": target.snapshot(result.state),
    }, indent=2, default=str))
    return 0


def cmd_cargo_repro(args: argparse.Namespace) -> int:
    """Run a rendered pallet ``cargo test`` from a witness JSON."""
    from .repro.cargo_run import run_pallet_cargo

    with open(args.witness, encoding="utf-8") as fh:
        witness = json.load(fh)
    result = run_pallet_cargo(witness["path"], witness.get("sequence", []),
                              witness.get("evidence", ""))
    print(json.dumps(result, indent=2))
    return {"PASS": 0, "UNAVAILABLE": 0, "FAIL": 1,
            "UNMODELLED": 1}.get(result["status"], 2)


def cmd_campaign(args: argparse.Namespace) -> int:
    profile = _load_profile(args.profile)
    authz = _load_authz(args.authz)
    workdir = Path(args.workdir)
    camp = Campaign(args.engagement, profile, authz, workdir)
    decision = authorize_active_testing(authz, args.asset)
    print(f"authorization for '{args.asset}': allowed={decision.allowed} "
          f"status={decision.status.value}")
    for b in decision.blockers:
        print(f"  blocker: {b}")
    from .toolchain.enforce import CompatibilityError

    try:
        result = camp.run_active(args.asset, compatibility=args.compatibility)
    except CompatibilityError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    path = camp.write_summary(result)
    print(f"campaign summary written to {path}")
    if not result.allowed:
        print(f"BLOCKED: {result.blocked_reason}")
        return 2
    # Automatic documentation: every finding the campaign produced is persisted to
    # the findings repository, so a meaningful operation never finishes without a
    # permanent, traceable record. A finding the engine classified CONFIRMED is
    # only stored CONFIRMED when its evidence resolves; otherwise it is downgraded.
    if result.findings:
        from .evidence import EvidenceStore
        from .findings import FindingRepository, document_finding

        repo = FindingRepository(args.findings_dir)
        store = EvidenceStore(Path(args.findings_dir) / "evidence")
        documented = [
            document_finding(
                repo, f, evidence_exists=lambda eid: store.get(eid) is not None
            )
            for f in result.findings
        ]
        print(f"documented {len(documented)} finding(s) in {args.findings_dir}")
    print(f"objectives={len(result.objectives)} chains={len(result.chains)}")
    print(f"open hypotheses: {len(result.next_hypotheses)}")
    return 0


def cmd_targets(args: argparse.Namespace) -> int:
    from .invariants import TARGET_SPECS

    payload = [
        {"name": s.name, "kind": s.kind, "guarded": s.guarded, "class": s.cls.__name__}
        for s in TARGET_SPECS
    ]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for s in payload:
        role = "guarded" if s["guarded"] else "vulnerable"
        print(f"  {s['name']:24} kind={s['kind']:8} {role:10} {s['class']}")
    print(f"\n{len(payload)} executable targets")
    return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    """The historical-exploit catalogue: what was exploited, and the model that replays it.

    ``list`` groups the entries by objective category; ``show`` prints one with
    its replay command and its stated limit; ``coverage`` reports any objective
    category with no entry, so a class the catalogue cannot name is a visible gap
    rather than an omission. An entry is a representative of the class, never a
    claim that a deployment is vulnerable.
    """
    from .incidents import render_coverage, render_list, render_show

    sub = getattr(args, "incidents_cmd", "list")
    if sub == "show":
        print(render_show(args.id))
        return 0
    if sub == "coverage":
        print(render_coverage())
        return 0
    print(render_list())
    return 0


def _reverse_render(report, *, as_json: bool) -> str:
    import json as _json

    if as_json:
        return _json.dumps(report.to_dict(), indent=2)
    lines = [f"runtime: {report.code_size} bytes",
             f"verdict: {report.verdict}",
             f"proxy: {report.proxy.get('kind', 'NONE')}"]
    lines.append(f"functions ({len(report.functions)}):")
    for fn in report.functions:
        if fn.summary_unknown:
            lines.append(f"  0x{fn.selector} {fn.signature or '(unresolved)'}"
                         "  writes=unknown  calls=unknown  caller=unknown")
        else:
            caller = "checked" if fn.caller_checked else ("seen" if fn.caller_seen else "none")
            calls = ", ".join(c.kind for c in fn.calls) or "-"
            slots = ["dynamic" if s is None else hex(s) for s in fn.storage_writes]
            lines.append(f"  0x{fn.selector} {fn.signature or '(unresolved)'}"
                         f"  writes={slots or '-'}  calls={calls}  caller={caller}")
        for reason in fn.incomplete:
            lines.append(f"    incomplete: {reason}")
    if report.findings:
        lines.append(f"leads ({len(report.findings)}):")
        for lead in report.findings:
            lines.append(f"  [{lead.severity_hint}] {lead.rule}  {lead.signature or lead.selector}"
                         f" @ {lead.offset:#06x}")
            lines.append(f"    evidence: {lead.evidence}")
            lines.append(f"    question: {lead.question}")
            lines.append(f"    limit:    {lead.limit}")
    else:
        lines.append("leads: none")
    if report.unresolved_selectors:
        lines.append("unresolved selectors: " + ", ".join(report.unresolved_selectors))
    for reason in report.incomplete:
        lines.append(f"incomplete: {reason}")
    for limit in getattr(report, "limits", []):
        lines.append(f"limit: {limit}")
    lines.append("note: a recovered body is UNMODELLED; a lead is never a finding.")
    return "\n".join(lines)


def cmd_reverse(args: argparse.Namespace) -> int:
    """Reverse-engineer a closed component from its runtime bytecode.

    The surface a decompiler gives is a lead, and this command is explicit about
    it: it recovers the CFG, the dispatch-reachable functions, their storage and
    call behaviour, the proxy shape and the selector names, then lists the leads
    the bytecode supports. ``INCOMPLETE`` (a dynamic jump, a truncated operand, no
    recovered function) exits 2 -- code that was not read is never reported clean.
    """
    from .reverse import reverse_report

    code = ""
    if args.code:
        raw = args.code
        if raw.startswith("@"):
            raw = open(raw[1:], "r", encoding="utf-8").read()
        elif not raw.startswith("0x") and all(c in "0123456789abcdefABCDEF" for c in raw) \
                and len(raw) > 2:
            raw = "0x" + raw
        code = raw
    elif args.address:
        from .deployed import ChainClient
        from .rpc import resolve_rpc

        resolution = resolve_rpc(args.chain, explicit=args.rpc)
        if not resolution.ok:
            print(f"reverse: no RPC for {args.chain}: {resolution.error}")
            return 2
        try:
            code = ChainClient(resolution.url).call("eth_getCode", [args.address, "latest"])
        except Exception as exc:  # a read failure is a blocked read, not empty code
            print(f"reverse: eth_getCode failed: {exc}")
            return 2
        if not code or code in ("0x", "0x0"):
            print(f"reverse: no code at {args.address} on {args.chain}")
            return 2
    else:
        print("reverse: pass --code HEX|@FILE or --address ADDR")
        return 2

    report = reverse_report(code, with_cfg=args.cfg)
    print(_reverse_render(report, as_json=args.json))
    if args.json and args.cfg and report.cfg is not None:
        import json as _json

        print(_json.dumps(report.cfg.to_dict(), indent=2))
    return 0 if report.verdict in ("LEADS ONLY", "NO LEADS") else 2


def cmd_market(args: argparse.Namespace) -> int:
    """Price a declared market-manipulation scenario.

    The scenario is data: a venue, its state, and the attacker's steps. The
    result is one number (net profit after gas and bribe) and a verdict. An
    unpriced asset, a missing state key or an unmodelled step is ``INCOMPLETE``
    and exits 2; the command never invents a price, a market or a profit.
    """
    import json as _json

    from .manipulation.sandbox import Scenario, run_scenario

    try:
        data = _json.loads(open(args.scenario, "r", encoding="utf-8").read())
    except (OSError, ValueError) as exc:
        print(f"market: cannot read scenario {args.scenario}: {exc}")
        return 2
    result = run_scenario(Scenario.from_dict(data))
    if args.json:
        print(_json.dumps(result.to_dict(), indent=2))
    else:
        print(f"venue: {result.venue}")
        print(f"verdict: {result.verdict}")
        for step in result.steps:
            print(f"  {step.kind:18s} {step.detail}")
        print(f"start={result.start_value} end={result.end_value} gross={result.gross}"
              f" gas={result.gas} bribe={result.bribe} net={result.net} ({result.unit})")
        for note in result.notes:
            print(f"note: {note}")
    return 0 if result.verdict in ("PROFITABLE", "UNPROFITABLE") else 2


def cmd_coverage(args: argparse.Namespace) -> int:
    """Report which objective categories the engine has an executable model for.

    The engine can only break an attack class it has a vulnerable/guarded target
    for, so a category with no model is a class every search is blind to. This
    renders the class-coverage ledger honestly: a category is ``modelled`` only
    when the registry actually holds its pair, and an unmodelled category is a
    named gap, never a silent omission. Exits non-zero when any category is
    unmodelled, so a caller fails closed on an uncovered class.
    """
    from .invariants import coverage_report, coverage_summary

    if getattr(args, "ratchet", None) is not None:
        from .ingest.ratchet import DEFAULT_CORPUS, measure_corpus, render

        report = measure_corpus(args.ratchet or DEFAULT_CORPUS)
        if getattr(args, "min_rate", None) is not None:
            report.min_rate = args.min_rate
        if getattr(args, "json", False):
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(render(report))
        return 0 if report.meets_target else 1

    if getattr(args, "unified", False):
        from .coverage_ledger import unified_coverage

        payload = unified_coverage()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0 if payload["status"] == "COMPLETE" else 1

    report = [c.to_dict() for c in coverage_report()]
    summary = coverage_summary()
    if args.out:
        Path(args.out).write_text(
            json.dumps({"summary": summary, "categories": report}, indent=2),
            encoding="utf-8",
        )
    for c in coverage_report():
        if c.coverage.value == "modelled":
            print(f"  [MODELLED]   {c.category:24} kind={c.kind:16} {c.representative}")
            if c.reason:
                print(f"               live: {c.reason}")
        else:
            print(f"  [{c.coverage.value.upper():10}] {c.category:24} {c.reason}")
    print(
        f"\n{summary['modelled']}/{summary['categories']} objective categories have an "
        f"executable vulnerable/guarded model"
    )
    if summary["unmodelled"]:
        print(
            f"GAP: {summary['unmodelled']} categor(ies) unmodelled -- every search is "
            f"blind to: {', '.join(summary['unmodelled_categories'])}"
        )
    if summary["prose_only"]:
        print(
            f"{summary['prose_only']} categor(ies) are deliberately prose-only (a live "
            f"system is required; named in PROSE_ONLY, not claimed as coverage): "
            f"{', '.join(summary['prose_only_categories'])}"
        )
    if not summary["unmodelled"]:
        if summary["prose_only"]:
            print(
                "Every category that can be executed has a representative model the "
                "engine can break; prose-only classes are reported as gaps, never as "
                "coverage."
            )
        else:
            print(
                "Every objective category has an executable representative model the "
                "engine can break; where the model is authorization-logic only, the "
                "live-validation caveat is recorded, not claimed as a live test."
            )
    live = summary.get("live_validation") or {}
    if live:
        print(
            f"live validation not claimed for {len(live)} authorization-logic model(s): "
            f"{', '.join(sorted(live))}"
        )
    return 1 if summary["unmodelled"] else 0


def cmd_coverage_engine(args: argparse.Namespace) -> int:
    """The Universal Vulnerability Coverage Engine, from the CLI.

    ``coverage-engine taxonomy`` prints the extensible class universe and how much of
    it has an executable model. ``coverage-engine assess`` classifies the taxonomy
    against a target profile and prints what is applicable, inapplicable (with a
    reason), or unresolved -- and the hypotheses and multi-stage paths it implies.
    Nothing here executes or confirms a finding; it is the coverage *plan*.
    """
    from .coverage_engine import (
        ApplicabilityEngine,
        ControllerConfig,
        ResearchController,
        SurfaceEnumerator,
        Taxonomy,
    )
    from .objectives import TargetProfile

    tax = Taxonomy()
    if args.ce_sub == "taxonomy":
        summary = tax.summary()
        for c in tax:
            tag = "MODELLED" if c.objective_category else "NO-MODEL"
            disc = " (discovered)" if c.discovered else ""
            print(f"  [{tag:9}] {c.key:26} band={c.default_band.value:8} "
                  f"needs={','.join(c.requires) or 'any'}{disc}")
        print(f"\n{summary['classes']} classes "
              f"({summary['curated']} curated, {summary['discovered']} discovered); "
              f"{summary['with_objective_model_link']} link to an executable model")
        print("A class with NO-MODEL is a recorded gap, not silent coverage.")
        return 0

    if args.ce_sub == "assess":
        profile = TargetProfile(
            name=args.target or "target", kind=args.kind or "unknown",
            assets=list(args.asset or []), entry_points=list(args.entry or []),
            roles=list(args.role or []), external_deps=list(args.dep or []),
            notes=args.notes or "",
        )
        if args.plan:
            result = ResearchController(tax, ControllerConfig(max_probes=0)).run(
                profile, probe=None)
            payload = {
                "summary": result.summary(),
                "priorities": result.priorities,
                "attack_paths": result.surface.to_dict()["paths"],
            }
            print(json.dumps(payload, indent=2))
            return 0
        applicability = ApplicabilityEngine(tax).classify(profile)
        surface = SurfaceEnumerator(tax).build(applicability, profile)
        print(f"surfaces detected: {', '.join(sorted(applicability.surfaces.tokens())) or 'none'}")
        for v in applicability.verdicts:
            print(f"  [{v.state.value:18}] {v.key:26} {v.reason}")
        counts = applicability.to_dict()["counts"]
        print(f"\napplicable={counts['applicable']} inapplicable={counts['inapplicable']} "
              f"unresolved={counts['unresolved']}")
        print(f"hypotheses={len(surface.hypotheses)} attack_paths={len(surface.paths)}")
        return 0

    print("usage: coverage-engine {taxonomy|assess}")
    return 2


def cmd_environment(args: argparse.Namespace) -> int:
    """The environment-agnostic execution backends, from the CLI.

    ``environment list`` probes every built-in backend *in this environment* and
    prints its confirmed capabilities and evidence tier. A backend that is not ready
    here is reported with its state, never assumed available. ``environment route``
    shows which backend would serve a given target-type + operation, or why none can.
    """
    from .environments import (
        DevnetAdapter,
        EnvironmentRegistry,
        ForkEvmAdapter,
        HttpServiceAdapter,
        LocalSourceAdapter,
        SequenceModelAdapter,
    )

    reg = EnvironmentRegistry()
    if args.root:
        reg.register(LocalSourceAdapter(args.root))
    if getattr(args, "compose", ""):
        reg.register(DevnetAdapter(args.compose, allow_exec=getattr(args, "allow_exec", False)))
    reg.register(HttpServiceAdapter(allow_hosts=tuple(args.allow_host or ())))
    if args.model:
        from .invariants.registry import make_target

        reg.register(SequenceModelAdapter(make_target(args.model)))
    rpc = getattr(args, "rpc", "") or os.environ.get("BLACKHEART_ETH_RPC", "")
    if rpc:
        reg.register(ForkEvmAdapter(rpc_url=rpc, block=getattr(args, "block", None)))
    reg.probe_all()

    if args.env_sub == "route":
        if not args.target_type or not args.operation:
            print("route requires --target-type and --operation")
            return 2
        decision = reg.route(args.target_type, args.operation,
                             required_tool=getattr(args, "tool", "") or "")
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.routed else 1

    matrix = reg.capability_matrix()
    print(json.dumps({
        "backends": matrix,
        "can_prove_real_execution": reg.can_prove_real_execution(),
        "note": "state is this host's probe result; an unready backend is reported, "
                "never assumed available",
    }, indent=2))
    return 0


def cmd_program(args: argparse.Namespace) -> int:
    """Universal program intelligence, from the CLI.

    ``program normalize --file PATH --program NAME --source-url URL`` reads a
    program's published policy text and prints the normalized policy, its provenance
    hash, and any uncertainty the parser could not establish (never a guess).
    ``program requirement`` prints the Gmail OAuth requirement for the read-only
    integration, including the restricted-scope blocker.
    """
    from .program_intel import PolicyNormalizer

    if args.prog_sub == "requirement":
        from .mail_intel import describe_requirement

        print(json.dumps(describe_requirement(), indent=2))
        return 0

    if args.prog_sub == "normalize":
        if not args.file:
            print("normalize requires --file")
            return 2
        text = Path(args.file).read_text(encoding="utf-8")
        if getattr(args, "html", False):
            # A rendered policy page is read as markup: table cells are separated,
            # so a published scope or rewards table is not one glued token.
            from .program_intel import html_to_text

            text = html_to_text(text)
        policy = PolicyNormalizer().normalize(
            text, program=args.program or "program",
            source_url=args.source_url or "", version=args.version or "",
        )
        print(json.dumps(policy.to_dict(), indent=2))
        if policy.uncertainties:
            print(f"\n{len(policy.uncertainties)} uncertaint(ies) recorded -- these were "
                  f"NOT guessed:")
            for u in policy.uncertainties:
                print(f"  - {u}")
        return 0

    if args.prog_sub == "scope":
        if not args.file:
            print("scope requires --file")
            return 2
        from .program_intel import bind_policy

        binding = bind_policy(
            Path(args.file).read_text(encoding="utf-8"),
            source=args.source_url or "",
        )
        payload = binding.to_dict()
        address = getattr(args, "address", "")
        if address:
            allowed, reason = binding.allows(address, getattr(args, "chain_id", None))
            payload["decision"] = {"address": address, "allowed": allowed,
                                   "reason": reason}
            print(json.dumps(payload, indent=2))
            return 0 if allowed else 1
        print(json.dumps(payload, indent=2))
        return 0 if binding.verified else 2

    if args.prog_sub == "refresh":
        from .bounty.gate import CandidateRecord
        from .program_intel.known import KnownIssueCorpus
        from .program_intel.refresh import refresh_policy

        old_text = Path(args.old).read_text(encoding="utf-8")
        new_text = Path(args.new).read_text(encoding="utf-8")
        record = None
        if args.record:
            record = CandidateRecord.from_dict(
                json.loads(Path(args.record).read_text(encoding="utf-8")))
        corpus = KnownIssueCorpus.load(args.known_issues) if args.known_issues else None
        result = refresh_policy(
            old_text, new_text, program=args.program or "program",
            old_url=args.old_url or "", new_url=args.new_url or "",
            record=record, known_issues=corpus,
        )
        payload = result.to_dict()
        if args.out:
            Path(args.out).write_text(
                json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        if args.write_record and result.record:
            Path(args.write_record).write_text(
                json.dumps(result.record, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    print("usage: program {normalize|scope|requirement|refresh}")
    return 2


def cmd_mail(args: argparse.Namespace) -> int:
    """Secure, read-only Gmail intelligence, from the CLI.

    ``mail status`` reports the integration's honest state and the restricted-scope
    blocker. ``mail import --file PATH`` runs the zero-OAuth manual-import fallback,
    which extracts opportunity *candidates* (never authorizations) from a message.
    """
    from .mail_intel import (
        Draft,
        DraftStore,
        GmailReadOnlyClient,
        ManualImporter,
        OpportunityIntake,
        describe_requirement,
    )

    if args.mail_sub == "status":
        client = GmailReadOnlyClient()
        print(json.dumps({"status": client.status().to_dict(),
                          "requirement": describe_requirement()}, indent=2))
        return 0

    if args.mail_sub == "import":
        if not args.file:
            print("import requires --file")
            return 2
        text = Path(args.file).read_text(encoding="utf-8")
        importer = ManualImporter()
        msg = importer.parse_json(text) if args.json else importer.parse_text(text)
        intake = OpportunityIntake()
        opp = importer.ingest(intake, msg, program=args.program or "")
        if opp is None:
            print("no opportunity extracted (empty body or duplicate)")
            return 1
        print(json.dumps(opp.to_dict(), indent=2))
        if msg.errors:
            print("\nprovenance warnings:")
            for e in msg.errors:
                print(f"  - {e}")
        return 0

    if args.mail_sub == "draft":
        store = DraftStore(args.out)
        draft = store.save(Draft(to=args.to, subject=args.subject, body=args.body,
                                  opportunity_id=args.opportunity or ""))
        print(json.dumps(draft.to_dict(), indent=2))
        return 0

    if args.mail_sub == "drafts":
        store = DraftStore(args.out)
        print(json.dumps([d.to_dict() for d in store.list()], indent=2))
        return 0

    print("usage: mail {status|import|draft|drafts}")
    return 2


@_fixture_command
def cmd_value(args: argparse.Namespace) -> int:
    """The universal value and profitability engine, from the CLI.

    ``value classify`` prints how each field of a target's reset snapshot is read
    (asset / liability / permission / protocol / other) -- the auditable answer to
    "what does this engine consider value here?". ``value targets`` runs the
    value model across every executable target and reports which ones expose
    trackable attacker value. ``value analyse`` prices a target's *discovered*
    violations (found by the adaptive search) into attacker profit, victim loss,
    and repeatability, so a broken invariant is told apart from a demonstrated
    extraction.
    """
    from .value import ValueModel, analyse
    from .invariants.registry import available_targets, make_target

    sub = getattr(args, "sub", "")

    if sub == "classify":
        target = make_target(args.target)
        snap = target.snapshot(target.reset())
        if not isinstance(snap, dict):
            print(json.dumps({"target": args.target, "snapshot_is_mapping": False}, indent=2))
            return 0
        model = ValueModel(snap)
        payload = {
            "target": args.target,
            "fields": {k: v.value for k, v in model.kinds.items()},
            "actors": sorted(model.actors()),
            "attacker_actor": model.attacker_actor(),
        }
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "targets":
        rows = []
        for name in available_targets():
            target = make_target(name)
            model = ValueModel(target.snapshot(target.reset()))
            rows.append({
                "target": name,
                "attacker_actor": model.attacker_actor(),
                "value_fields": sorted(k for k, v in model.kinds.items()
                                       if v.value in ("asset", "liability", "permission")),
            })
        tracked = [r for r in rows if r["attacker_actor"]]
        if args.out:
            Path(args.out).write_text(json.dumps(rows, indent=2), encoding="utf-8")
        for r in rows:
            mark = r["attacker_actor"] or "-"
            print(f"  {r['target']:26} attacker={mark:10} value_fields={','.join(r['value_fields']) or '-'}")
        print(f"\n{len(tracked)}/{len(rows)} targets expose attacker-identifiable value")
        return 0

    if sub == "analyse":
        from .statespace.adaptive import AdaptiveConfig, AdaptiveExplorer
        from .discovery.harness import ModelTarget
        target = make_target(args.target)
        mt = ModelTarget(target)
        rep = AdaptiveExplorer(mt, AdaptiveConfig(
            seed=args.seed, max_steps=args.steps, max_sequences=args.budget)).explore()
        priced = []
        for v in rep.violations:
            acct = analyse(mt, v.minimal_sequence, v.invariant_id, target.name)
            priced.append({"invariant": v.invariant_id, **acct.to_dict()})
        payload = {
            "target": target.name,
            "sequences_executed": rep.sequences_tried,
            "violations": len(rep.violations),
            "priced": priced,
            "note": ("Attacker profit is measured from the target's own snapshots. A "
                     "violation with no established value movement is a state "
                     "manipulation, not a demonstrated extraction."),
        }
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        for p in priced:
            print(f"  {p['invariant']:28} profit={p['attacker_profit']:>24} "
                  f"victim_loss={p['victim_loss']:>24} impact={p['financial_impact_established']}")
        if not priced:
            print("  no violations found within budget")
        return 0

    print(json.dumps({"error": f"unknown value subcommand: {sub}"}, indent=2))
    return 2


@_fixture_command
def cmd_assure(args: argparse.Namespace) -> int:
    """The assurance layer: bounded-exhaustive certification and the search portfolio.

    ``assure certify`` enumerates *every* sequence up to a depth over the target's
    declared alphabet and checks every invariant -- the only search allowed to say
    "no counterexample exists" (up to the bound, which it prints with its limits).
    ``assure portfolio`` runs every strategy on one target, unions the
    counterexamples, prices them, and reports which strategy covered what.
    """
    from .assurance import (
        CertifyConfig,
        OracleAuditConfig,
        PortfolioConfig,
        audit_oracles,
        certify,
        run_portfolio,
    )

    sub = getattr(args, "sub", "")
    action = getattr(args, "assure_action", "")

    if action == "bmc":
        from .symbolic.smt import smt_available, use_smt

        depth = int(args.depth)
        max_paths = int(getattr(args, "max_paths", 200_000) or 200_000)
        if getattr(args, "source", None):
            from .assurance.source_bmc import escalate
            from .control import load_source_tree
            from .ingest.solidity import scan_source
            from .ingest.synthesize import synthesize

            surfaces = [surface for rel, text in
                        load_source_tree(args.source).items()
                        for surface in scan_source(text, rel)]
            named = [s for s in surfaces
                     if getattr(args, "contract", None) in (None, s.name)]
            if args.contract:
                named = [s for s in surfaces if s.name == args.contract]
            if not named:
                print(f"assure bmc: no contract "
                      f"{getattr(args, 'contract', '')!r} under {args.source}",
                      file=sys.stderr)
                return 2
            try:
                target, _report = synthesize(named[0])
            except Exception as exc:  # noqa: BLE001 -- an unreadable tree is a gap
                print(f"assure bmc: cannot model {named[0].name}: {exc}",
                      file=sys.stderr)
                return 2
            if smt_available():
                with use_smt():
                    result = escalate(target, depth=depth, max_paths=max_paths)
            else:
                result = escalate(target, depth=depth, max_paths=max_paths)
            print(json.dumps(result.to_dict(), indent=2) if args.json else result.line())
            return 0 if result.found else 2

        from .assurance.bmc import bmc, load_spec

        if not getattr(args, "spec", None):
            print("assure bmc: give --spec FILE or --source PATH", file=sys.stderr)
            return 2
        try:
            ops, invariant, domains, initial = load_spec(args.spec)
        except Exception as exc:  # noqa: BLE001 -- an unreadable spec is a gap
            print(f"assure bmc: cannot read {args.spec}: {exc}", file=sys.stderr)
            return 2
        if smt_available():
            with use_smt():
                result = bmc(ops, invariant, domains=domains, initial=initial,
                             depth=depth, max_paths=max_paths)
        else:
            result = bmc(ops, invariant, domains=domains, initial=initial,
                         depth=depth, max_paths=max_paths)
        print(json.dumps(result.to_dict(), indent=2) if args.json else result.line())
        return 0 if result.found else 2

    if action in ("induct", "infer", "live"):
        from .assurance.induction import induct
        from .assurance.liveness import liveness
        from .invariants.infer import infer

        target = _make_target(args.target)
        if action == "infer":
            if getattr(args, "prove", False):
                from .invariants.infer import prove_inferred
                proof = prove_inferred(target, depth=args.depth,
                                       max_states=args.max_states)
                print(json.dumps(proof.to_dict(), indent=2) if args.json
                      else proof.line())
                decided = bool(proof.proved or proof.violated)
                return 0 if decided and not proof.unknown else 2
            result = infer(target, depth=args.depth, max_states=args.max_states)
            print(json.dumps(result.to_dict(), indent=2) if args.json
                  else result.line())
            return 0 if result.survivors else 2
        if action == "live":
            result = liveness(target, args.goal, depth=args.depth,
                              max_states=args.max_states)
            print(json.dumps(result.to_dict(), indent=2) if args.json
                  else result.line())
            # A decided verdict is exit 0 (a dead end is a *found* defect, like
            # a certifier witness); only "could not decide" is exit 2.
            return 0 if result.verdict in ("LIVE", "DEAD_END") else 2
        invariants = ([inv for inv in target.invariants()
                       if inv.inv_id == args.inv] if args.inv
                      else target.invariants())
        if not invariants:
            print(f"assure induct: no invariant {args.inv!r}; known: "
                  f"{', '.join(i.inv_id for i in target.invariants())}",
                  file=sys.stderr)
            return 2
        results = [induct(target, inv, depth=args.depth,
                          max_states=args.max_states) for inv in invariants]
        if args.json:
            print(json.dumps([r.to_dict() for r in results], indent=2))
        else:
            for result in results:
                print(result.line())
        # INDUCTIVE and VIOLATED are both decisions; UNKNOWN is not.
        return 0 if all(r.verdict in ("INDUCTIVE", "VIOLATED")
                        for r in results) else 2

    if action == "refine":
        from .assurance.induction import refine

        result = refine(_make_target(args.old), _make_target(args.new),
                        depth=args.depth, max_states=args.max_states)
        print(json.dumps(result.to_dict(), indent=2) if args.json else result.line())
        return 0 if result.verdict in ("PRESERVED", "BROKEN") else 2

    target = _make_target(args.target)
    if sub == "oracles":
        audit = audit_oracles(target, OracleAuditConfig(
            max_depth=args.depth,
            max_sequences=args.max_sequences,
        ))
        payload = audit.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"target={target.name} states_sampled={audit.states_sampled} "
              f"numeric_paths={audit.numeric_paths} invariants={len(audit.findings)}")
        for f in audit.findings:
            print(f"  {f.inv_id:32} verdict={f.verdict:15} evals={f.evaluations:5} "
                  f"raised={f.raised:5} flips={f.mutation_flips:4}")
        print(audit.verdict_line())
        return 0

    if sub == "certify":
        cert = certify(target, CertifyConfig(
            max_depth=args.depth,
            max_sequences=args.max_sequences,
            price_findings=not args.no_price,
            cache_dir=getattr(args, "incremental", "") or "",
        ))
        payload = cert.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"target={target.name} alphabet={cert.alphabet_size} "
              f"depth={cert.complete_to_depth}/{cert.max_depth} "
              f"tested={cert.sequences_tested} space={cert.sequences_in_space} "
              f"exhaustive={cert.exhaustive}")
        print(cert.verdict_line())
        for v in cert.violations:
            print(f"  - {v['invariant_id']}: length={v['length']} "
                  f"attacker_reachable={v['reachable_by_attacker']} "
                  f"sequence={[s['action'] for s in v['minimal_sequence']]}")
        return 0

    if sub == "portfolio":
        strategies = tuple(args.strategies.split(",")) if args.strategies else None
        cfg = PortfolioConfig(
            seed=args.seed,
            certify_depth=args.depth,
            certify_max_sequences=args.max_sequences,
            corpus_sequences=args.runs,
            random_runs=args.random_runs,
            workers=getattr(args, "workers", 1),
            **({"strategies": strategies} if strategies else {}),
        )
        res = run_portfolio(target, cfg)
        payload = res.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"target={target.name} strategies={len(res.stages)}")
        for s in res.stages:
            note = f" ({s.note})" if s.note else ""
            err = f" ERROR={s.error}" if s.error else ""
            print(f"  {s.strategy:10} sequences={s.sequences:>7} "
                  f"found={','.join(s.invariants_found) or '-'}{note}{err}")
        if res.oracle_audit is not None:
            print(res.oracle_audit.verdict_line())
        print(res.verdict_line())
        for v in res.violations:
            acct = v.get("economic") or {}
            print(f"  - {v['invariant_id']}: length={v['length']} strategy={v['strategy']} "
                  f"profit={acct.get('attacker_profit', '?')} "
                  f"victim_loss={acct.get('victim_loss', '?')}")
        return 0

    if sub == "directed":
        from .discovery.certify import certify_directed

        cert = certify_directed(
            target, max_depth=args.depth, max_states=args.max_sequences,
            beam_width=args.beam, param_sets=args.param_sets)
        payload = cert.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"target={target.name} proven={cert.proven} explored={cert.explored} "
              f"bound={cert.bound}")
        print(cert.reason)
        for step in cert.witness:
            print(f"  {step.actor} {step.action} {step.params}")
        return 0

    print(json.dumps({"error": f"unknown assure subcommand: {sub}"}, indent=2))
    return 2


def cmd_hunt(args: argparse.Namespace) -> int:
    """The universal hunt: one command that runs every engine, in order.

    Composes the existing stages -- cross-target recall, the search portfolio,
    path certification, independent verification, the ordering search, and the
    memory write-back -- into a single operation with one honest verdict. It
    introduces no new engine: every stage calls a tested module and the result
    carries that module's own verdict.
    """
    from .hunt import HuntConfig, hunt

    stages = tuple(s.strip() for s in args.stages.split(",") if s.strip()) if args.stages else None
    strategies = tuple(s.strip() for s in args.strategies.split(",") if s.strip()) if args.strategies else ()

    source = getattr(args, "source", "")
    control_source = getattr(args, "control_source", "")
    contract = getattr(args, "contract", "")
    derived = None
    if source:
        from .ingest.source_model import (
            ModelNotDerivable,
            derive_model_target,
            find_control_contract,
        )

        try:
            requested_control = getattr(args, "control_contract", "") or contract
            derived = derive_model_target(source, contract=contract)
            derived_control = None
            if control_source:
                # A control is a different implementation of the same interface
                # (`SafeBank` beside `VulnerableBank`). Deriving a twin under its
                # own name namespaces its steps and invariants by *that* name, so
                # nothing in it could replay the witness or match the invariant --
                # a genuinely vulnerable twin read as a clean control. Renaming it
                # to the target's name is what makes the control discriminate.
                rename_to = contract if requested_control != contract else ""
                try:
                    derived_control = derive_model_target(
                        control_source, contract=requested_control,
                        rename_to=rename_to)
                except ModelNotDerivable as exc:
                    if getattr(args, "control_contract", "") or not contract \
                            or derived.kind != "solidity":
                        raise
                    # The twin is named something else and the operator did not
                    # say what: identify it by interface overlap, never by guess.
                    auto = find_control_contract(source, control_source, contract)
                    if not auto.found:
                        raise ModelNotDerivable(
                            f"the control source holds no twin of {contract!r} "
                            f"({auto.status}: {auto.reason}); name it with "
                            "--control-contract") from exc
                    derived_control = derive_model_target(
                        control_source, contract=auto.contract, rename_to=contract)
                    print(f"control: {auto.contract} identified in "
                          f"{control_source} by interface overlap "
                          f"({auto.interface_overlap:.0%} of {contract}'s API)",
                          file=sys.stderr)
                    # The compatibility authority must name the twin this run
                    # actually read, so the grant is rebuilt from the discovery.
                    args.control_contract = auto.contract
        except ModelNotDerivable as exc:
            print(f"hunt: {exc}", file=sys.stderr)
            return 2
        if contract and derived.kind != "solidity":
            print(f"hunt: --contract applies to a Solidity tree; this source is a "
                  f"{derived.kind} model", file=sys.stderr)
            return 2
        # A guarded control is inferred from the target's own tree when one is not
        # declared: a witness with no control is UNKNOWN, and an operator who has to
        # name a twin by hand is the round trip this removes. Discovery never
        # invents one (a same-body sibling is refused), and --no-auto-control keeps
        # the old behaviour for a caller who wants it.
        auto_control: dict = {}
        if not control_source and not getattr(args, "no_auto_control", False):
            from .assurance.control import AutoControl, discover_in_tree

            # The twin rule reads a Solidity tree. On any other model it does not
            # apply, and saying so is better than scanning for a contract that
            # cannot be there.
            auto = (discover_in_tree(source, contract or derived.name)
                    if derived.kind == "solidity" else
                    AutoControl("NOT_APPLICABLE",
                                reason=("control inference reads a Solidity tree; "
                                        f"this source is a {derived.kind} model")))
            auto_control = auto.to_dict()
            if auto.found:
                control_source = source
                # The twin must be derived *as* the target, for the same reason a
                # renamed control is: a composed model namespaces its invariant ids
                # by contract name, so a `SafeBank`-namespaced control declares no
                # `VulnerableBank:...` invariant and the verifier reads the absent
                # invariant as a pass. Naming it on the args is what makes the
                # deferred factory below rename it too.
                args.control_contract = auto.contract
                derived_control = derive_model_target(
                    control_source, contract=auto.contract,
                    rename_to=(contract if auto.contract != contract else ""))
                # Progress goes to stderr: stdout carries the result, and a
                # `--json` payload must stay one document.
                print(f"hunt: control DISCOVERED {auto.contract} "
                      f"({auto.interface_overlap:.0%} API overlap) -- {auto.reason}",
                      file=sys.stderr)
            elif auto.status != "NOT_APPLICABLE":
                print(f"hunt: control {auto.status.lower().replace('_', ' ')} "
                      f"-- {auto.reason}", file=sys.stderr)
        target: object = derived.target
        cfg_target = lambda: derive_model_target(source, contract=contract).target  # noqa: E731
        control_contract = (getattr(args, "control_contract", "") or contract)
        cfg_control = (
            (lambda: derive_model_target(
                control_source, contract=control_contract,
                rename_to=contract if control_contract != contract else "").target)
            if derived_control else None)
        control_name = derived_control.name if derived_control else ""
        # A local tree is authorised by its own identity (path + content digest)
        # through source_authority(), never by a third party's record.
        compatibility = None
    else:
        target = args.target
        cfg_target = None
        auto_control = {}

        def control_factory() -> object:
            return _make_target(args.control)

        cfg_control = control_factory if args.control else None
        control_name = args.control or ""
        compatibility = args.compatibility

    cfg = HuntConfig(
        **({"stages": stages} if stages else {}),
        seed=args.seed,
        certify_depth=args.depth,
        certify_max_sequences=args.max_sequences,
        corpus_sequences=args.runs,
        random_runs=args.random_runs,
        strategies=strategies,
        profile=args.profile,
        actor=args.actor,
        concolic_rounds=args.concolic_rounds,
        scenario=args.scenario or "",
        max_attacker_steps=args.max_attacker_steps,
        max_orderings=args.max_orderings,
        memory=args.memory,
        memory_path=args.memory_path,
        target_factory=cfg_target,
        control_factory=cfg_control,
        control_name=control_name,
        auto_control=auto_control,
        in_scope=(True if args.in_scope else None),
        scope_reference=args.scope_reference or "",
        authorization_gate_passed=(True if args.authorized else None),
    )
    from .toolchain.enforce import CompatibilityError

    try:
        if source:
            from .ingest.source_model import source_authority

            with source_authority():
                result = hunt(target, cfg, compatibility=None)
        else:
            result = hunt(target, cfg, compatibility=compatibility)
    except CompatibilityError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    repro = None
    if (source and getattr(args, "repro", False) and derived
            and derived.kind in ("javascript", "typescript")):
        from .ingest.js_ts_repro import run_js_ts_repro

        witness = None
        for item in (*result.certified, *result.reproduced, *result.verified):
            if item.get("minimal_sequence") or item.get("witness"):
                witness = item
                break
        repro = run_js_ts_repro(derived, witness, source_path=source)
    elif (source and getattr(args, "repro", False) and derived
            and derived.kind == "python"):
        from .ingest.js_ts_repro import _ops_payload, _steps
        from .repro.lang import LanguageReproSpec, run_language_repro

        witness = None
        for item in (*result.certified, *result.reproduced, *result.verified):
            if item.get("minimal_sequence") or item.get("witness"):
                witness = item
                break
        try:
            ops = _ops_payload(derived, _steps(witness))
            repro = run_language_repro(LanguageReproSpec(
                language="python",
                source=derived.target.source_path or source,
                class_name=derived.target.name.split(":")[-1],
                invariant=str(witness.get("invariant_id", "conservation")),
                steps=tuple({"action": o["action"], "args": o["args"]}
                            for o in ops),
            ))
        except (ValueError, TypeError):
            repro = None
    if source and getattr(args, "unnamed", False):
        try:
            from .relations import investigate
            from .relations.execute import execute_relations
            report = investigate(
                path=source, contract=contract,
                control=(derived_control.target if derived_control else None))
            if getattr(args, "unnamed_execute", False):
                report = execute_relations(report, source=source,
                                           control_source=control_source,
                                           contract=contract)
            result.relations = report.to_dict()
        except Exception as exc:  # noqa: BLE001 -- a lead stage must not sink the hunt
            result.relations = {"status": "ERROR",
                                "detail": f"{type(exc).__name__}: {exc}"}
    from . import jsonio as _jsonio

    payload = result.to_dict()
    if repro is not None:
        payload["reproduction"] = repro.to_dict()
    if args.out:
        Path(args.out).write_text(_jsonio.dumps(payload, indent=2), encoding="utf-8")

    if args.json:
        print(_jsonio.dumps(payload, indent=2))
        return 0

    print(f"hunt target={result.target} stages={len(result.stages)}")
    if getattr(args, "source", ""):
        kind = derived.kind if derived else "source"
        control_line = (f"control: {control_source}" if control_source
                        else "no control")
        print(f"  source-derived {kind} model: {args.source} ({control_line})"
              " -- a model claim, not a deployed-program confirmation")
    for s in result.stages:
        mark = "ran " if s.ran else "skip"
        err = f" ERROR={s.error}" if s.error else ""
        print(f"  {s.stage:9} {mark} {s.summary}{err}")
    print(f"  candidates={len(result.candidates)} certified={len(result.certified)} "
          f"verified={len(result.verified)} reproduced={len(result.reproduced)} "
          f"recalled_seeds={result.recalled_seeds} remembered={result.remembered}")
    print(result.verdict_line())
    rel = result.relations or {}
    if rel:
        print(f"  relations: {rel.get('verdict')} "
              f"bounded={len(rel.get('bounded', []))} "
              f"generated={rel.get('generated', 0)}"
              + ("" if rel.get("bounded") else " (a relation is a lead)"))
    if repro is not None:
        print(f"  reproduction: {repro.status}"
              + (f" -- {repro.detail}" if repro.detail else ""))
    for v in result.verified:
        acct = v.get("economic") or {}
        print(f"  + VERIFIED {v['invariant_id']} profit={acct.get('attacker_profit', '?')} "
              f"victim_loss={acct.get('victim_loss', '?')}")
    for v in result.reproduced:
        why = (v.get("reasons") or [""])[0]
        print(f"  ~ REPRODUCED {v['invariant_id']}"
              + (f" -- {why}" if why else " (supply --control to establish the twin)"))
    for c in result.certified:
        print(f"  - CERTIFIED {c['invariant_id']} witness_len={len(c['witness'])}")
    if result.ordering:
        prof = result.ordering.get("most_profitable")
        viol = result.ordering.get("violating")
        print(f"  ordering: tried={result.ordering.get('orderings_tried')} "
              f"violating={'yes' if viol else 'no'} "
              f"most_profitable={prof.get('attacker_profit') if prof else 0}")
    # Non-zero exit only when nothing was proven AND nothing was even found, so a
    # caller can gate on it; a lead still exits 0 (it is a real result).
    return 0 if (result.candidates or result.certified or result.verified
                 or result.ordering) else 1


def cmd_lang_repro(args: argparse.Namespace) -> int:
    """Execute a declarative reproduction in a breadth language's runtime."""
    from .repro.lang import (LanguageReproSpec, parse_repro_output,
                             run_language_repro)

    if args.cmd:
        from .ingest.source_model import source_authority
        with source_authority():
            try:
                proc = subprocess.run(args.cmd, shell=True, capture_output=True,
                                      text=True, timeout=args.timeout)
            except subprocess.TimeoutExpired:
                print(f"lang-repro: command timed out after {args.timeout}s",
                      file=sys.stderr)
                return 1
        outcome = parse_repro_output("cmd", proc)
        if args.json:
            print(json.dumps(outcome.to_dict(), indent=2))
        else:
            print(f"lang-repro cmd: {outcome.status}"
                  + (f" -- {outcome.detail}" if outcome.detail else ""))
        return 0 if outcome.status in ("REPRODUCED", "FAIL") else 1

    if args.spec_dir:
        results = []
        for path in sorted(Path(args.spec_dir).glob("*.json")):
            try:
                spec = LanguageReproSpec.from_dict(
                    json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                results.append({"spec": str(path), "status": "UNMODELLED",
                                "detail": str(exc), "observed": {}})
                continue
            results.append({"spec": str(path), **run_language_repro(spec).to_dict()})
        if not results:
            print(f"lang-repro: no *.json specs in {args.spec_dir}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for item in results:
                line = f"{Path(item['spec']).name}: {item['status']}"
                if item.get("detail"):
                    line += f" -- {item['detail']}"
                print(line)
            counts: dict[str, int] = {}
            for item in results:
                counts[item["status"]] = counts.get(item["status"], 0) + 1
            print("summary: " + ", ".join(
                f"{k}={v}" for k, v in sorted(counts.items())))
        return 0

    if not args.spec:
        print("lang-repro: pass --spec FILE or --spec-dir DIR", file=sys.stderr)
        return 2
    try:
        payload = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        spec = LanguageReproSpec.from_dict(payload)
    except (OSError, ValueError) as exc:
        print(f"lang-repro: cannot read spec: {exc}", file=sys.stderr)
        return 2
    outcome = run_language_repro(spec)
    if args.json:
        print(json.dumps(outcome.to_dict(), indent=2))
    else:
        print(f"lang-repro {spec.language}: {outcome.status}"
              + (f" -- {outcome.detail}" if outcome.detail else ""))
    return 0 if outcome.status in ("REPRODUCED", "FAIL") else 1


def cmd_crew(args: argparse.Namespace) -> int:
    """One supervisor, many bounded units: plan the DAG or run it.

    The crew composes existing engines; it adds ordering, a shared budget and a
    separate verifier unit, not a new search engine. A unit's result is carried
    verbatim and the aggregate verdict is never stronger than the weakest unit.
    """
    from .crew import CrewConfig, CrewError, plan_mission, run_crew
    from .toolchain.enforce import CompatibilityError

    strategies = tuple(s.strip() for s in args.strategies.split(",") if s.strip())
    in_scope = True if args.in_scope else False if args.out_of_scope else None
    authorized = (True if args.authorized
                  else False if args.not_authorized else None)
    repro_spec = None
    if getattr(args, "repro_spec", ""):
        with open(args.repro_spec) as _f:
            repro_spec = json.load(_f)
    try:
        config = CrewConfig(
            mission=args.mission or "",
            target=args.target or "",
            source=args.source or "",
            strategies=strategies or ("exhaustive",),
            depth=args.depth,
            max_sequences=args.max_sequences,
            corpus_sequences=args.corpus_sequences,
            random_runs=args.random_runs,
            profile=args.profile,
            actor=args.actor,
            control=args.control or "",
            workers=args.workers,
            budget_turns=args.budget_turns,
            in_scope=in_scope,
            authorization_gate_passed=authorized,
            scope_reference=args.scope_reference or "",
            compatibility=args.compatibility,
            audit_path=args.audit or "",
            engine=args.engine or "",
            repro_spec=repro_spec,
        )
        if args.crew_cmd == "plan":
            plan = plan_mission(config)
            if args.json:
                print(json.dumps(plan.to_dict(), indent=2))
            else:
                print(f"crew plan ({plan.kind}): {len(plan.units)} unit(s)")
                for unit in plan.units:
                    deps = (f" <- {', '.join(unit.depends_on)}"
                            if unit.depends_on else "")
                    print(f"  {unit.name:22} {unit.role.value:8} "
                          f"{unit.engine}{deps}")
            return 0
        result = run_crew(config)
    except CompatibilityError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (ValueError, CrewError) as exc:
        print(f"crew: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"crew {result.verdict}: {result.target}")
        for outcome in result.outcomes:
            print(f"  {outcome.unit:22} {outcome.status:8} "
                  f"{outcome.verdict:12} {outcome.summary}")
        for note in result.notes:
            print(f"  note: {note}")
    return 0 if result.verdict not in ("BLOCKED", "INCOMPLETE") else 2


@_fixture_command
def cmd_differential(args: argparse.Namespace) -> int:
    """Run each vulnerable/guarded pair and assert the expected contrast.

    For every pair the vulnerable model MUST yield at least one
    attacker-reachable violation and the guarded model MUST yield none. A pair
    that does not behave this way is a regression in the engine or a target.

    A random walk is not a proof of absence: a narrow numeric window (accumulate
    debt past the borrow LTV but stay under the liquidation threshold, then
    liquidate) can sit a few steps away and still be missed by sampling. When the
    random search finds nothing on the vulnerable twin, the pair escalates to the
    bounded-exhaustive certifier, which enumerates *every* sequence to ``--depth``
    and therefore cannot miss a violation inside that bound. The guarded twin is
    certified with the same bound, so the contrast is established by the same
    search on both sides rather than by sampling on one and exhaustion on the
    other.
    """
    from .assurance import CertifyConfig, certify
    from .invariants import DIFFERENTIAL_PAIRS, FuzzConfig, StatefulFuzzer
    from .invariants.registry import make_target

    cfg = FuzzConfig(runs=args.runs, steps_per_run=args.steps, seed=args.seed)
    depth = max(0, int(getattr(args, "depth", 4)))
    pairs = list(DIFFERENTIAL_PAIRS)
    target = getattr(args, "target", None)
    if target:
        pairs = [p for p in pairs if p[0] == target]
        if not pairs:
            known = ", ".join(p[0] for p in DIFFERENTIAL_PAIRS[:8])
            print(f"differential: no vulnerable target named {target!r} "
                  f"(examples: {known}, ...)")
            return 2
    results = []
    ok = True
    for vuln, guard, hypothesis in pairs:
        vr = StatefulFuzzer(make_target(vuln), cfg).run()
        gr = StatefulFuzzer(make_target(guard), cfg).run()
        v_reach = [f for f in vr.failures if f.reachable_by_attacker]
        broken = sorted({f.inv_id for f in v_reach})
        strategy = "fuzz"
        witness = None
        if not v_reach and depth > 0:
            cert = certify(make_target(vuln),
                           CertifyConfig(max_depth=depth, price_findings=False))
            hits = [v for v in cert.violations if v.get("reachable_by_attacker")]
            if hits:
                # The contrast only holds if the same exhaustive search leaves the
                # guarded twin clean; otherwise the pair proves nothing.
                gcert = certify(make_target(guard),
                                CertifyConfig(max_depth=depth, price_findings=False))
                if not gcert.violations:
                    v_reach = hits
                    broken = sorted({v["invariant_id"] for v in hits})
                    strategy = "certify"
                    witness = hits[0]["minimal_sequence"]
        passed = bool(v_reach) and len(gr.failures) == 0
        ok = ok and passed
        results.append({
            "pair": f"{vuln} / {guard}",
            "hypothesis": hypothesis,
            "vulnerable_failures": len(vr.failures),
            "vulnerable_attacker_reachable": len(v_reach),
            "guarded_failures": len(gr.failures),
            "invariants_broken": broken,
            "detected_by": strategy,
            "witness": witness,
            "passed": passed,
        })
        mark = "PASS" if passed else "FAIL"
        note = "" if strategy == "fuzz" else f" (certified at depth {depth})"
        print(f"[{mark}] {vuln:22} vs {guard:22} "
              f"vuln_fail={len(vr.failures):2} guarded_fail={len(gr.failures):2}{note}")
    if args.out:
        Path(args.out).write_text(json.dumps(results, indent=2), encoding="utf-8")
    escalated = sum(1 for r in results if r["detected_by"] == "certify")
    print(f"\n{sum(r['passed'] for r in results)}/{len(results)} differential pairs "
          f"behaved as expected ({escalated} found only by the certifier)")
    return 0 if ok else 1


def cmd_symbolic_harness(args: argparse.Namespace) -> int:
    """Render a forge-std-free symbolic harness (for Halmos) from a JSON spec."""
    from .symbolic.harness import HarnessError, harness_from_dict, render_harness

    try:
        data = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        text = render_harness(harness_from_dict(data))
    except (OSError, ValueError, HarnessError) as exc:
        print(f"symbolic-harness: {exc}")
        return 2
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


@_fixture_command
def cmd_differential_fuzz(args: argparse.Namespace) -> int:
    """Differential-fuzz two registered targets and report snapshot divergences."""
    from .fuzz.differential import DifferentialError, differential_fuzz
    from .invariants.registry import make_target

    try:
        report = differential_fuzz(make_target(args.reference),
                                   make_target(args.candidate),
                                   runs=args.runs, steps=args.steps, seed=args.seed)
    except (KeyError, DifferentialError) as exc:
        print(f"differential-fuzz: {exc}")
        return 2
    if args.out:
        Path(args.out).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    state = "CLEAN" if report.clean else "DIVERGENCE"
    print(f"[{state}] {args.reference} vs {args.candidate}: "
          f"{len(report.divergences)} divergence(s) over {report.compared} sequence(s) "
          f"(a divergence is a lead, not a finding)")
    return 0 if report.clean else 1


def cmd_properties(args: argparse.Namespace) -> int:
    """Compile a property spec into invariants and (optionally) a Foundry test."""
    from .fuzz.properties import PropertyError, load_specs, render_invariant_test

    try:
        props, specs = load_specs(Path(args.spec).read_text(encoding="utf-8"))
    except (OSError, PropertyError) as exc:
        print(f"properties: {exc}")
        return 2
    if args.out:
        sol = render_invariant_test(props, contract_name=args.contract_name,
                                    target_type=args.target_type, target_ctor=args.target_ctor)
        Path(args.out).write_text(sol, encoding="utf-8")
        print(f"wrote {args.out} ({len(specs)} invariant(s))")
    else:
        for spec in specs:
            print(f"{spec.inv_id}: {spec.title}")
    return 0


def cmd_threatintel(args: argparse.Namespace) -> int:
    """Ingest a public threat-intel feed into LEAD regression fixtures."""
    from .threatintel import ThreatIntelError, ingest, ingest_from_url, write_fixtures

    try:
        if args.url:
            result = ingest_from_url(args.url, args.source, allow_network=args.allow_network)
        elif args.input:
            result = ingest(json.loads(Path(args.input).read_text(encoding="utf-8")), args.source)
        else:
            print("threatintel: provide --input FILE or --url URL")
            return 2
    except (OSError, ValueError, ThreatIntelError) as exc:
        print(f"threatintel: {exc}")
        return 2
    if args.out:
        write_fixtures(result.patterns, args.out)
        print(f"wrote {len(result.patterns)} fixture(s) to {args.out}")
    print(f"accepted={len(result.patterns)} skipped={len(result.skipped)} (all LEAD)")
    for skip in result.skipped:
        print(f"  skipped #{skip['index']}: {skip['reason']}")
    return 0


def _ton_emit_surface(surface, label: str, as_json: bool) -> None:
    import json

    if as_json:
        print(json.dumps(surface.to_dict(), indent=2))
        return
    print(f"{label} surface: {surface.root}")
    print(f"  contracts: {len(surface.contracts)}  "
          f"handlers: {len(surface.handlers)}")
    for h in surface.handlers:
        guard = "guarded" if h.guarded else "NO-GUARD"
        print(f"  {h.path}:{h.line} {h.contract}.{h.name} ({h.kind}) [{guard}]")
        if h.reason:
            print(f"    {h.reason}")
    if surface.unmodelled:
        print("  not modelled:")
        for item in surface.unmodelled:
            print(f"    - {item}")


def _ton_emit_derived(target, surface, cert, as_json: bool) -> None:
    import json

    from .ton import UNMODELLED

    payload = {
        "root": surface.root,
        "enabled_ops": sorted(target.enabled_ops),
        "derived_unguarded": sorted(target.derived_unguarded),
        "unmodelled_handlers": list(target.unmodelled_handlers),
        "invariants": [i.inv_id for i in target.invariants()],
        "unmodelled": list(UNMODELLED),
    }
    if cert is not None:
        payload["certificate"] = cert.to_dict()
        payload["target_kind"] = "derived"
    if as_json:
        print(json.dumps(payload, indent=2))
        return
    print(f"TON derived model: {surface.root}")
    print(f"  enabled ops: {', '.join(sorted(target.enabled_ops)) or '(none matched)'}")
    unguarded = ", ".join(sorted(target.derived_unguarded)) or "(none)"
    print(f"  unguarded privileged handlers (leads): {unguarded}")
    if target.unmodelled_handlers:
        print(f"  unmodelled handlers: {', '.join(target.unmodelled_handlers)}")
    if cert is not None:
        for v in cert.violations[:5]:
            seq = " -> ".join(f"{s['actor']}.{s['action']}({s['params']})"
                              for s in v.get("minimal_sequence", []))
            print(f"  LEAD {v['invariant_id']}: {seq}")
        if not cert.violations:
            print("  no invariant broken within the bound")
        if cert.unevaluable:
            print("  unevaluable: " + ", ".join(cert.unevaluable))


def cmd_ton(args: argparse.Namespace) -> int:
    """TON (The Open Network) reference model and bounded certification."""
    import json

    from .assurance import CertifyConfig, certify
    from .ton import TON_OPS, UNMODELLED, TONTarget

    if args.ton_command == "model":
        payload = {
            "name": TONTarget.name,
            "operations": [
                {"name": o.name, "actors": list(o.actors), "params": list(o.params),
                 "description": o.description}
                for o in TON_OPS
            ],
            "invariants": [i.inv_id for i in TONTarget().invariants()],
            "unmodelled": list(UNMODELLED),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("TON reference model: " + payload["name"])
            for o in payload["operations"]:
                print(f"  {o['name']:14} actors={','.join(o['actors'])} "
                      f"params={','.join(o['params'])}")
            print("invariants:")
            for inv in payload["invariants"]:
                print(f"  {inv}")
            print("not modelled:")
            for item in payload["unmodelled"]:
                print(f"  - {item}")
        return 0

    if args.ton_command in ("from-tact", "from-func"):
        if args.ton_command == "from-tact":
            from .ton.tact import scan_tact
            surface, label = scan_tact(args.path), "Tact"
        else:
            from .ton.func import scan_func
            surface, label = scan_func(args.path), "FunC"
        _ton_emit_surface(surface, label, args.json)
        return 0

    if args.ton_command in ("model-from-tact", "model-from-func"):
        from .ton.derive import derive_target
        if args.ton_command == "model-from-tact":
            from .ton.tact import scan_tact
            surface = scan_tact(args.path)
        else:
            from .ton.func import scan_func
            surface = scan_func(args.path)
        target = derive_target(surface)
        cert = None
        if args.certify:
            cert = certify(target, CertifyConfig(
                max_depth=args.depth, max_sequences=args.max_sequences,
                price_findings=False,
            ))
        _ton_emit_derived(target, surface, cert, args.json)
        return 0

    if args.ton_command == "hunt":
        from .hunt.orchestrator import HuntConfig, hunt
        from .toolchain.enforce import self_test_record
        from .ton.derive import derive_target
        from .ton.func import scan_func
        from .ton.tact import scan_tact

        def _derive(path):
            surf = scan_tact(path)
            if not surf.handlers:
                surf = scan_func(path)
            model = derive_target(surf)
            # A derived model is BLACKHEART's own, not a third-party component, so
            # it runs under the repository-bound self-test record.
            model.repository = "blackheart"
            return model, surf

        model, surface = _derive(args.path)
        control_path = getattr(args, "control", "") or ""
        control_surface = _derive(control_path)[1] if control_path else None
        result = hunt(model, HuntConfig(
            stages=("search", "certify", "verify"),
            certify_depth=args.depth,
            certify_max_sequences=args.max_sequences,
            target_factory=lambda: _derive(args.path)[0],
            control_factory=(lambda: _derive(control_path)[0]) if control_path else None,
            in_scope=True if getattr(args, "in_scope", False) else None,
            authorization_gate_passed=True if getattr(args, "authorized", False) else None,
            scope_reference=getattr(args, "scope_ref", "") or "",
        ), compatibility=self_test_record())
        payload = result.to_dict()
        payload["surface"] = surface.to_dict()
        if control_surface is not None:
            payload["control_surface"] = control_surface.to_dict()
        if args.json:
            print(json.dumps(payload, indent=2))
            return 0
        print(f"TON hunt: {surface.root}")
        if control_surface is not None:
            print(f"  control: {control_surface.root} (guarded twin)")
        print(f"  verdict: {payload['verdict']}")
        for stage in payload["stages"]:
            if stage["ran"]:
                note = f" (error: {stage['error']})" if stage["error"] else ""
                print(f"  {stage['stage']}: {stage['summary']}{note}")
        if payload["verdict"].startswith("VERIFIED"):
            print("  note: model-level verification (fresh re-run + discriminating "
                  "control); not a deployed-contract confirmation.")
        return 0

    if args.ton_command == "ledger":
        from .ingest.ledger_synth import synthesize_ledger

        synthesis = synthesize_ledger(args.path, "tact")
        if synthesis.target is None:
            payload = synthesis.to_dict()
            payload["verdict"] = "UNMODELLED"
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"Tact ledger: {args.path}")
                print("UNMODELLED -- no Tact contract with a balances map and a "
                      "value-moving method was modelled")
                for name, reason in synthesis.unmodelled:
                    print(f"  {name}: {reason}")
                for note in synthesis.notes:
                    print(f"  note: {note}")
            return 2

        cert = certify(synthesis.target, CertifyConfig(
            max_depth=args.depth, max_sequences=args.max_sequences,
            price_findings=False))
        payload: dict = {"target": synthesis.to_dict(), "certificate": cert.to_dict()}
        control_cert = None
        control_path = getattr(args, "control", "") or ""
        if control_path:
            control_syn = synthesize_ledger(control_path, "tact")
            if control_syn.target is not None:
                control_cert = certify(control_syn.target, CertifyConfig(
                    max_depth=args.depth, max_sequences=args.max_sequences,
                    price_findings=False))
                payload["control_certificate"] = control_cert.to_dict()
            else:
                payload["control_target"] = control_syn.to_dict()
        broken = {v["invariant_id"] for v in cert.violations}
        if not broken:
            verdict = "NO_VIOLATION" if cert.exhaustive else "INCOMPLETE"
        elif control_cert is not None and broken <= {
                v["invariant_id"] for v in control_cert.violations}:
            verdict = "CONTROL_ALSO_VIOLATES"
        else:
            verdict = "BROKEN"
        payload["verdict"] = verdict
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Tact ledger certification: {synthesis.target.name}")
            print(f"  modelled: {', '.join(synthesis.modelled)}")
            for name, reason in synthesis.unmodelled:
                print(f"  unmodelled: {name} -- {reason}")
            print(f"  verdict: {verdict}")
            for violation in cert.violations:
                print(f"  VIOLATION {violation['invariant_id']} "
                      f"len={violation['length']}")
            if control_cert is not None:
                state = "violates too" if control_cert.violations else "holds"
                print(f"  control: {state}")
            if cert.exhaustive and not cert.broke:
                print(f"  no counterexample up to depth {cert.max_depth}")
        return 0 if verdict == "NO_VIOLATION" else 1

    target = TONTarget(vulnerable=args.vulnerable)
    cert = certify(target, CertifyConfig(
        max_depth=args.depth, max_sequences=args.max_sequences,
        price_findings=False,
    ))
    payload = cert.to_dict()
    payload["target_kind"] = "vulnerable" if args.vulnerable else "guarded"
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"ton certify target={payload['target_kind']} depth={cert.max_depth} "
              f"alphabet={cert.alphabet_size} tested={cert.sequences_tested} "
              f"exhaustive={cert.exhaustive}")
        for v in cert.violations[:5]:
            seq = " -> ".join(f"{s['actor']}.{s['action']}({s['params']})"
                              for s in v.get("minimal_sequence", []))
            print(f"  BROKEN {v['invariant_id']}: {seq}")
        if not cert.violations:
            print("  no declared invariant broken within the bound")
        if cert.unevaluable:
            print("  unevaluable: " + ", ".join(cert.unevaluable))
    if args.expect == "vulnerable":
        return 0 if cert.violations else 1
    if args.expect == "guarded":
        return 0 if not cert.violations else 1
    return 0


def cmd_pallet(args: argparse.Namespace) -> int:
    """Synthesise a Substrate pallet's balance accounting and certify it.

    Exit 0 = no counterexample up to the bound, 1 = a counterexample was found,
    2 = no dispatchable could be modelled (which is never a clean result).
    """
    from .assurance import CertifyConfig, certify
    from .ingest.rust import ingest_rust
    from .ingest.rust_synth import synthesize_pallet

    synthesis = synthesize_pallet(ingest_rust(args.path))
    payload = synthesis.to_dict()

    if args.pallet_command == "synth":
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Rust pallet synthesis: {args.path}")
            print(f"  modelled: {', '.join(synthesis.modelled) or '(none)'}")
            for name, reason in synthesis.unmodelled:
                print(f"  unmodelled: {name} -- {reason}")
            for note in synthesis.notes:
                print(f"  note: {note}")
        return 0 if synthesis.target is not None else 2

    if synthesis.target is None:
        payload["verdict"] = "UNMODELLED"
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("UNMODELLED -- no dispatchable could be modelled")
            for name, reason in synthesis.unmodelled:
                print(f"  {name}: {reason}")
        return 2

    cert = certify(synthesis.target, CertifyConfig(
        max_depth=args.depth, price_findings=False))
    payload["certificate"] = cert.to_dict()
    payload["verdict"] = ("BROKEN" if cert.broke
                          else "NO_VIOLATION" if cert.exhaustive
                          else "INCOMPLETE")
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Rust pallet certification: {synthesis.target.name}")
        print(f"  modelled: {', '.join(synthesis.modelled)}")
        print(f"  verdict: {payload['verdict']}")
        for violation in cert.violations:
            print(f"  VIOLATION {violation['invariant_id']} "
                  f"len={violation['length']}")
        if cert.exhaustive and not cert.broke:
            print(f"  no counterexample up to depth {cert.max_depth}")
    return 0 if payload["verdict"] == "NO_VIOLATION" else 1


def cmd_cosmos(args: argparse.Namespace) -> int:
    """Cosmos reference model, Go message surface, and bounded certification."""
    import json

    from .assurance import CertifyConfig, certify
    from .cosmos import COSMOS_OPS, UNMODELLED, CosmosTarget, model_from_go
    from .ingest.golang import ingest_go

    if args.cosmos_command == "model":
        payload = {
            "name": CosmosTarget.name,
            "operations": [
                {"name": o.name, "actors": list(o.actors), "params": list(o.params),
                 "description": o.description}
                for o in COSMOS_OPS
            ],
            "invariants": [i.inv_id for i in CosmosTarget().invariants()],
            "unmodelled": list(UNMODELLED),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("Cosmos reference model: " + payload["name"])
            for o in payload["operations"]:
                print(f"  {o['name']:18} actors={','.join(o['actors'])} params={','.join(o['params'])}")
            print("invariants:")
            for inv in payload["invariants"]:
                print(f"  {inv}")
            print("not modelled:")
            for item in payload["unmodelled"]:
                print(f"  - {item}")
        return 0

    if args.cosmos_command == "from-go":
        report = ingest_go(args.path)
        surface = model_from_go(report)
        payload = surface.to_dict()
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Go / Cosmos surface: {surface.root}")
            print(f"  handlers: {len(surface.handlers)}  stubs: {surface.stubs}")
            for h in surface.handlers:
                guard = "guarded" if h.guarded else "NO-GUARD"
                print(f"  {h.path}:{h.line} {h.receiver}.{h.name} -> {h.message} ({guard})")
                if h.reason:
                    print(f"    {h.reason}")
            if surface.boundaries:
                print("  boundaries:")
                for b in surface.boundaries:
                    print(f"    - {b}")
            print("  not modelled:")
            for item in surface.unmodelled:
                print(f"    - {item}")
        return 0

    target = CosmosTarget(vulnerable=args.vulnerable)
    cert = certify(target, CertifyConfig(
        max_depth=args.depth, max_sequences=args.max_sequences,
        price_findings=False,
    ))
    payload = cert.to_dict()
    payload["target_kind"] = "vulnerable" if args.vulnerable else "guarded"
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"cosmos certify target={payload['target_kind']} depth={cert.max_depth} "
              f"alphabet={cert.alphabet_size} tested={cert.sequences_tested} "
              f"exhaustive={cert.exhaustive}")
        for v in cert.violations[:5]:
            seq = " -> ".join(f"{s['actor']}.{s['action']}({s['params']})"
                              for s in v.get("minimal_sequence", []))
            print(f"  BROKEN {v['invariant_id']}: {seq}")
        if not cert.violations:
            print("  no declared invariant broken within the bound")
        if cert.unevaluable:
            print("  unevaluable: " + ", ".join(cert.unevaluable))
    if args.expect == "vulnerable":
        return 0 if cert.violations else 1
    if args.expect == "guarded":
        return 0 if not cert.violations else 1


def cmd_adversary(args: argparse.Namespace) -> int:
    """Adversary emulation: list the profiles, or plan one profile's campaign.

    The plan is objective-first: it starts from what the actor wants to take,
    checks the profile can afford the preconditions, and lays out the stages with
    the engine that runs each, the evidence it must produce, and the condition the
    actor must wait for. Without an authorization record no stage is executable --
    the reasoning is free, the execution is gated.
    """
    from .adversary import PROFILES, plan_campaign, profile, scanner_contrast
    from .scope import load_record

    if args.adversary_command == "profiles":
        payload = {"profiles": [p.to_dict() for p in PROFILES.values()],
                   "scanner_contrast": scanner_contrast()}
        if args.json:
            print(json.dumps(payload, indent=2))
            return 0
        for p in PROFILES.values():
            print(f"{p.name:12} tier={p.tier.value:11} dwell={p.dwell_days:3}d "
                  f"capital={p.capital_units:>12,}")
            print(f"  {p.summary}")
            print(f"  capabilities: {', '.join(sorted(c.value for c in p.capabilities))}")
        print("\nwhat a stateless scanner cannot see:")
        for row in scanner_contrast():
            print(f"  {row['stage']:10} cannot: {row['scanner_cannot']}")
        return 0

    record = load_record(args.authz) if getattr(args, "authz", None) else None
    plan = plan_campaign(
        profile(args.profile), args.objective, args.asset,
        target=getattr(args, "target", "") or "", record=record,
    )
    if args.json:
        print(json.dumps({**plan.to_dict(), "scanner_contrast": scanner_contrast()},
                         indent=2))
    else:
        print(plan.summary())
    return 0 if plan.feasible else 1


@_fixture_command
def cmd_adversary_prove(args: argparse.Namespace) -> int:
    """State the negative as a bounded theorem, or refute it with a witness."""
    from .adversary.prove import ATTACK, NO_ATTACK, prove_no_attack
    from .invariants.registry import make_target

    try:
        target = make_target(args.target)
    except KeyError as exc:
        print(f"adversary prove: {exc}", file=sys.stderr)
        return 2
    theorem = prove_no_attack(target, args.profile, depth=args.depth,
                              actor=args.actor,
                              max_sequences=args.max_sequences)
    if args.json:
        print(json.dumps(theorem.to_dict(), indent=2))
    else:
        print(theorem.line())
    # A refuted theorem is a decision; only an undecided one is exit 2.
    return 0 if theorem.verdict in (NO_ATTACK, ATTACK) else 2


def cmd_adversary_search(args: argparse.Namespace) -> int:
    """Search a registry target within the budget a profile's capital and patience buy.

    This adds no search: it runs the bounded-exhaustive certifier at the derived
    depth over the profile's transaction scope, replays every witness, and reports
    the profile-appropriate set. A witness is a lead, never a finding; a clean
    result is only as strong as the conditioned bound.
    """
    from .adversary import profile, search_for_profile
    from .invariants.registry import make_target

    if getattr(args, "corpus", ""):
        from .discovery.corpus import corpus

        target = {case.case_id: case for case in corpus()}[args.corpus].vulnerable()
    else:
        target = make_target(args.target)

    result = search_for_profile(
        target, profile(args.profile),
        depth=getattr(args, "depth", None),
        actor=getattr(args, "actor", "") or None,
        max_sequences=getattr(args, "max_sequences", 200000),
        price_findings=not getattr(args, "no_price", False),
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.summary())
    # A witness that does not reproduce is an engine inconsistency, not a lead.
    return 0 if result.reproducible else 1


@_fixture_command
def cmd_verify(args: argparse.Namespace) -> int:
    # Malformed input is a user error, not a crash: report it and exit 2.
    try:
        finding_data = json.loads(Path(args.finding).read_text(encoding="utf-8"))
        ctx_data = json.loads(Path(args.ctx).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"error: cannot read the finding/context: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:  # json.JSONDecodeError is a ValueError
        print(f"error: the finding/context is not valid JSON: {exc}", file=sys.stderr)
        return 2
    try:
        finding = Finding.from_dict(finding_data)
    except (TypeError, ValueError) as exc:
        print(f"error: invalid --finding: {exc}", file=sys.stderr)
        return 2
    if not isinstance(ctx_data, dict):
        print("error: --ctx must be a JSON object of verification context fields",
              file=sys.stderr)
        return 2
    known = {f.name for f in fields(VerificationContext)}
    unknown = sorted(set(ctx_data) - known - {"reproduce"})
    if unknown:
        print(f"error: unknown --ctx field(s): {', '.join(unknown)}; "
              f"valid fields are: {', '.join(sorted(known - {'reproduce'}))}",
              file=sys.stderr)
        return 2
    ctx = VerificationContext(
        **{k: v for k, v in ctx_data.items() if k != "reproduce"}
    )
    result = IndependentVerifier().verify(finding, ctx)
    print(json.dumps(result.to_dict(), indent=2))
    # The exit code must agree with the verdict: a rejected finding is not a pass.
    confirmed = result.classification == Classification.CONFIRMED
    if not confirmed:
        print(f"verify: {result.classification.value} -- not a confirmed finding",
              file=sys.stderr)
    return 0 if confirmed else 1


def cmd_triage(args: argparse.Namespace) -> int:
    """Run the deterministic weak-finding gate on one finding class + evidence."""
    from .verify.triage import TriageGate

    verdict = TriageGate().evaluate(
        args.category, args.evidence,
        chain_demonstrated=args.chain_demonstrated,
    )
    if args.json:
        print(json.dumps(verdict.to_dict(), indent=2))
    else:
        print(f"{verdict.category}: {verdict.disposition}")
        for sig in verdict.kill_signals:
            missing = sig.get("missing_evidence") or []
            extra = f" (missing: {', '.join(missing)})" if missing else ""
            print(f"  - {sig['id']}: {sig['reason']}{extra}")
            if sig.get("upstream"):
                print(f"    upstream: {sig['upstream']}")
        if verdict.chain_required:
            print(f"  chain required: {verdict.chain_required}")
        if verdict.disposition == "PASS":
            print("  no kill signal; the independent verifier still decides the outcome")
    # REJECT -> exit 2 (do not report). DOWNGRADE/PASS -> 0.
    return 2 if verdict.reject else 0


def cmd_engines(args: argparse.Namespace) -> int:
    """Engine integration layer: discover, inspect, run, verify, report."""
    from .engines import get_adapter, list_engines
    from .engines import report as eng_report
    from .engines import session as eng_session

    sub = args.sub

    if sub == "stage":
        from .engines.stage import DEFAULT_ENGINES, run_engine_stage
        from .toolchain.enforce import load_record

        record = None
        if getattr(args, "compatibility", ""):
            try:
                record = load_record(args.compatibility)
            except (OSError, ValueError, TypeError) as exc:
                print(f"could not load compatibility record: {exc}", file=sys.stderr)
                return 2
        names = tuple(s.strip() for s in (args.engines or "").split(",") if s.strip())
        report = run_engine_stage(
            args.source,
            compatibility=record,
            engines=names or DEFAULT_ENGINES,
            workspace=getattr(args, "workdir", None),
            options={"timeout_s": args.timeout} if args.timeout else None,
            generate_harness=getattr(args, "generate_harness", False),
            contract=getattr(args, "harness_contract", ""),
            asset=getattr(args, "harness_asset", ""),
            harness_template=getattr(args, "harness_template", ""),
            control=getattr(args, "harness_control", ""),
            oracle=getattr(args, "harness_oracle", ""),
            control_oracle=getattr(args, "harness_control_oracle", ""),
            target_component=(getattr(args, "target_component", "")
                              or getattr(record, "target_component", "")),
            repository=(getattr(args, "repository", "")
                        or getattr(record, "repository", "")),
            commit=(getattr(args, "commit", "") or getattr(record, "commit", "")),
        )
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(f"engines stage source={report.source}")
            for e in report.entries:
                print(f"  {e.engine:8} {e.state:18} "
                      f"invoked={'yes' if e.invoked else 'no':3} "
                      f"findings={len(e.findings)} {e.detail}")
                if e.harness:
                    print(f"      harness: {e.harness.get('template')} "
                          f"contract={e.harness.get('contract')} "
                          f"skipped={len(e.harness.get('skipped', []))}")
            print(report.verdict_line())
        return 0 if report.invoked else 2

    if sub == "list":
        rows = []
        for name in list_engines():
            a = get_adapter(name, args.workdir)
            rows.append({**a.describe(),
                         "state": a.verify_health().state.value,
                         "version": a.verify_health().version})
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(f"{r['name']:8} {r['state']:20} v{r['version'] or '-':12} "
                      f"[{r['license']}] {r['description']}")
                print(f"         {r['upstream_url']}")
        return 0

    if sub in ("bootstrap", "doctor"):
        from .engines.toolchain import bootstrap, doctor, format_doctor

        only = [args.engine] if args.engine else None
        if sub == "bootstrap" and getattr(args, "check", False):
            from .readiness.toolchain import check_toolchain

            readiness = check_toolchain()
            payload = readiness.to_dict()
            payload["install"] = "./install.sh --core" if readiness.missing else ""
            payload["full_install"] = ("./install.sh"
                                       if readiness.recommended_missing else "")
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print("toolchain bootstrap check")
                for name in readiness.required:
                    if name in readiness.present:
                        print(f"  [ok]      {name}  {readiness.present[name]}")
                    else:
                        print(f"  [MISSING] {name}")
                for name in readiness.recommended_missing:
                    print(f"  [missing] {name}  (full run)")
                if readiness.missing:
                    print("install: ./install.sh --core")
                elif readiness.recommended_missing:
                    print("full install: ./install.sh")
                else:
                    print("all required and recommended tools are present")
            return 0 if readiness.ready else 2
        if sub == "bootstrap":
            report = bootstrap(only=only, python=args.python,
                               log=lambda m: print(m, file=sys.stderr))
        else:
            report = doctor(only=args.engine or None)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_doctor(report))
        return 0 if report["ok"] else 1

    if sub == "capabilities":
        if not args.engine:
            print("--engine is required", file=sys.stderr)
            return 2
        a = get_adapter(args.engine, args.workdir)
        caps = [c.to_dict() for c in a.inspect_capabilities()]
        if args.json:
            print(json.dumps({"engine": args.engine, "capabilities": caps}, indent=2))
        else:
            h = a.verify_health()
            print(f"{args.engine}: {h.state.value} ({h.detail})")
            for c in caps:
                mark = "x" if c["available"] else " "
                print(f"  [{mark}] {c['key']:22} {c['label']}")
        return 0

    if sub == "verify":
        name = args.engine or ""
        names = [name] if name else list_engines()
        out = []
        for n in names:
            a = get_adapter(n, args.workdir)
            h = a.verify_health()
            ok, reason = a.validate_configuration()
            out.append({"engine": n, "state": h.state.value, "version": h.version,
                        "detail": h.detail, "config_ok": ok, "config_reason": reason})
        print(json.dumps(out, indent=2))
        # Exit non-zero only if a *requested* engine is unavailable.
        if name and out and out[0]["state"] in ("MISSING", "UNSUPPORTED", "CONFIGURATION_ERROR"):
            return 1
        return 0

    if sub == "run":
        engines = [e.strip() for e in (args.engines or "").split(",") if e.strip()] or None
        authz = _load_authz(args.authz) if args.authz else None
        opts = _engine_options(args.options)
        from .toolchain.enforce import CompatibilityError

        try:
            outcome = eng_session.run_session(
                args.workdir, args.target, engines=engines, authz=authz,
                asset=args.asset or "", allow_local=args.allow_local,
                engine_options=opts, compatibility=args.compatibility,
            )
        except CompatibilityError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if not outcome.allowed:
            print(f"BLOCKED: {outcome.blocked_reason}", file=sys.stderr)
            return 2
        result = outcome.result
        print(f"engines run complete: target={result.target}")
        for e in result.engines:
            print(f"  {e.engine:8} {e.state:12} findings={e.findings} {e.detail}")
        if result.missing_engines:
            print(f"  missing engines: {', '.join(result.missing_engines)}")
        print(f"  candidates={len(result.candidates)} clusters={len(result.clusters)} "
              f"confirmed={len(result.confirmed)} chains={len(result.chains)}")
        if args.report:
            written = eng_report.write_reports(
                result, Path(args.report), engagement=args.engagement or "",
                authz_status="AUTHORIZED" if authz else "local/disposable")
            print(f"  reports: {written}")
        return 0

    if sub == "health":
        from .engines import health as eng_health

        names = [args.engine] if getattr(args, "engine", "") else list_engines()
        adapters = [get_adapter(n, args.workdir) for n in names]
        if getattr(args, "history", 0) or getattr(args, "regressions", False):
            samples = eng_health.history(path=args.store,
                                         limit=getattr(args, "history", 0) or 0)
            if not samples:
                print(f"no health samples recorded in {eng_health.store_path(args.store)}",
                      file=sys.stderr)
                return 2
            payload = {"store": str(eng_health.store_path(args.store)),
                       "samples": [s.to_dict() for s in samples],
                       "transitions": eng_health.regressions(samples)}
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                for s in samples:
                    states = ", ".join(f"{e}={v.get('state', '?')}"
                                       for e, v in sorted(s.engines.items()))
                    print(f"{s.at}  {s.host}  {states}")
                moves = payload["transitions"]
                print(f"\nregressions: {len(moves)}")
                for m in moves:
                    print(f"  {m['at']}  {m['engine']}  {m['from']} -> {m['to']}"
                          f"  {m.get('detail', '')}")
            return 2 if payload["transitions"] else 0

        sample = eng_health.probe(adapters)
        previous = eng_health.history(path=args.store, limit=1)
        moves = eng_health.transitions(previous[0], sample) if previous else []
        if getattr(args, "record", False):
            path = eng_health.record(sample, path=args.store)
        else:
            path = eng_health.store_path(args.store)
        payload = {"sample": sample.to_dict(), "store": str(path),
                   "recorded": bool(getattr(args, "record", False)),
                   "transitions": moves}
        if args.json:
            print(json.dumps(payload, indent=2, default=str))
        else:
            for name, row in sorted(sample.engines.items()):
                print(f"{name:10} {row.get('state', ''):20} "
                      f"v{row.get('version') or '-':12} {row.get('detail', '')}")
            if moves:
                print("\nchanges since the last sample:")
                for m in moves:
                    print(f"  {m['engine']:10} {m['kind']:9} {m['from']} -> {m['to']}")
            elif previous:
                print("\nno change since the last sample")
            if not getattr(args, "record", False):
                print(f"\n(pass --record to append to {path})")
        regressed = [m for m in moves if m["kind"] == "REGRESSED"]
        return 2 if regressed else 0

    if sub == "bench":
        from .engines import bench as eng_bench
        from .toolchain.enforce import load_record, self_test_record

        record_obj = None
        if getattr(args, "compatibility", ""):
            try:
                record_obj = load_record(args.compatibility)
            except (OSError, ValueError, TypeError) as exc:
                print(f"could not load compatibility record: {exc}", file=sys.stderr)
                return 2
        elif getattr(args, "self_test", False):
            record_obj = self_test_record()
        else:
            print("engines bench runs a target through the compatibility gate: "
                  "pass --compatibility RECORD, or --self-test for the in-repo corpus",
                  file=sys.stderr)
            return 2
        try:
            corpus_name, cases = eng_bench.load_corpus(args.corpus)
        except (OSError, ValueError, KeyError) as exc:
            print(f"could not load corpus {args.corpus}: {exc}", file=sys.stderr)
            return 2
        names = ([n.strip() for n in args.engines.split(",") if n.strip()]
                 if getattr(args, "engines", "") else
                 [n for n in ("slither", "semgrep", "codeql") if n in list_engines()])
        adapters = [get_adapter(n, args.workdir) for n in names]
        options: dict = {}
        for n in names:
            options[n] = {"repository": args.repository or ""}
        if "codeql" in names and getattr(args, "codeql_license", ""):
            options["codeql"].update(license=args.codeql_license,
                                     repository=args.repository or "")
        budget = None
        if getattr(args, "budget_seconds", 0) or getattr(args, "engine_timeout", 0):
            from .engines.orchestrator import EngineBudget

            budget = EngineBudget(
                max_seconds=args.budget_seconds or None,
                per_engine_seconds=args.engine_timeout or None,
                max_workers=max(1, args.workers or 1))
        result = eng_bench.run_bench(
            cases, adapters, root=args.corpus, corpus=corpus_name,
            compatibility=record_obj, engine_options=options, budget=budget,
            workers=max(1, args.workers or 1), repository=args.repository or "",
            commit=getattr(args, "commit", "") or "")
        if args.out:
            eng_bench.store(result, args.out)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2, default=str))
        else:
            print(result.render())
            if args.out:
                print(f"\nwritten to {args.out}")
        missed = sum(s.misses for s in result.scores)
        return 2 if (missed and getattr(args, "fail_on_miss", False)) else 0

    if sub == "routing":
        from .engines import bench as eng_bench
        from .engines.routing import route

        names = ([n.strip() for n in args.engines.split(",") if n.strip()]
                 if getattr(args, "engines", "") else list_engines())
        adapters = [get_adapter(n, args.workdir) for n in names]
        gaps = tuple(g.strip() for g in (getattr(args, "model_gaps", "") or "").split(",")
                     if g.strip())
        measured = eng_bench.measured_from(args.bench) if getattr(args, "bench", "") else {}
        decision = route(adapters, attack_class=args.attack_class,
                         target_types=(tuple(x.strip() for x in
                                             (getattr(args, "target_types", "") or "").split(",")
                                             if x.strip()) or None),
                         model_gaps=gaps, measured=measured or None)
        if args.json:
            print(json.dumps(decision.to_dict(), indent=2, default=str))
        else:
            req = decision.requirement
            if req:
                print(f"class {req.attack_class!r}: modelled={req.modelled} kind={req.kind or '-'}")
                print(f"  needs: {', '.join(sorted(req.required)) or 'nothing (no engine can exercise it)'}")
                print(f"  why:   {req.why}")
            print("\nselected (in run order):")
            for name in decision.names:
                print(f"  {name:10} {decision.roles.get(name, ''):9}")
            if decision.skipped:
                print("\nskipped, with the reason:")
                for s in decision.skipped:
                    print(f"  {s.engine:10} {s.reason}")
            for note in decision.notes:
                print(f"\nnote: {note}")
        return 0

    if sub == "status":
        print(json.dumps(eng_session.engine_status(args.workdir), indent=2))
        return 0

    if sub == "cancel":
        path = eng_session.request_cancel(args.workdir)
        print(f"cancellation requested: {path}")
        return 0

    if sub == "findings":
        result = eng_session.load_state(args.workdir)
        if result is None:
            print(f"no engine run in {args.workdir}", file=sys.stderr)
            return 2
        clusters = [c.to_dict() for c in result.clusters]
        print(json.dumps(clusters, indent=2, default=str))
        return 0

    if sub == "document":
        try:
            ids = eng_session.document_run(args.workdir, args.findings_dir, name=args.name)
        except eng_session.EngineSessionError as e:
            print(str(e), file=sys.stderr)
            return 2
        print(f"documented {len(ids)} cluster(s) into {args.findings_dir}")
        for i in ids:
            print(f"  {i}")
        return 0

    if sub == "report":
        result = eng_session.load_state(args.workdir)
        if result is None:
            print(f"no engine run in {args.workdir}", file=sys.stderr)
            return 2
        if args.stdout:
            fmt = args.format
            if fmt == "md":
                print(eng_report.render_markdown(result, engagement=args.engagement or ""))
            elif fmt == "json":
                print(eng_report.render_json(result, engagement=args.engagement or ""))
            else:
                print(eng_report.render_sarif(result))
            return 0
        written = eng_report.write_reports(
            result, Path(args.out), engagement=args.engagement or "",
            formats=tuple(args.format.split(",")))
        print(json.dumps(written, indent=2))
        return 0

    print(f"unknown engines subcommand {sub!r}", file=sys.stderr)
    return 2


def _resolve_named_compiler(value: str) -> str:
    """A ``--compiler`` version resolves to a verified binary; a path is used as given.

    A deployment is built with the compiler its authors pinned, and recompiling
    it with a newer one changes the runtime (Ethos: 0.8.26 deployed, 0.8.33 in
    the tree). Naming the version lets the recompile reproduce the deployment;
    the official release is SHA-256 verified before it runs, and
    ``$BLACKHEART_SOLC_INSTALL=off`` keeps a missing version a hard failure.
    """
    text = (value or "").strip()
    if not text:
        return ""
    import re as _re

    if _re.fullmatch(r"v?\d+\.\d+\.\d+(\+commit\.[0-9a-f]+)?", text):
        from .ingest.solc import _versioned_solc
        from .toolchain.solc_install import ensure_solc, install_policy

        installed = _versioned_solc(text)
        if installed:
            return installed
        if install_policy():
            path, _why = ensure_solc(text)
            if path:
                return path
        raise SystemExit(f"deployment bind: solc {text} is not installed and could not "
                         "be fetched (set BLACKHEART_SOLC_INSTALL=off to keep it a "
                         "hard NO_COMPILER)")
    if not Path(text).exists():
        raise SystemExit(f"deployment bind: --compiler {text!r} is neither a version "
                         "nor an existing file")
    return text


def cmd_deployment(args: argparse.Namespace) -> int:
    """Bind a live deployment to a component and a compatibility record."""
    from .ingest.deployment import bind_deployment, read_source_tree, write_binding

    local_source = read_source_tree(args.source) if getattr(args, "source", "") else None
    binding = bind_deployment(
        args.address, args.chain,
        repository=args.repository, commit=args.commit,
        rpc_url=args.rpc, component=args.component,
        smoke_test=args.smoke_test, timeout=args.timeout,
        include_paths=args.include_path, remappings=args.remapping,
        equivalence=getattr(args, "equivalence", True),
        local_source=local_source,
        compiler=_resolve_named_compiler(getattr(args, "compiler", "")),
        # A tree is also the project: its foundry.toml/remappings.txt and its
        # pinned compiler are what make the recompile reproduce the runtime.
        source_root=args.source if local_source and Path(args.source).is_dir() else "",
    )
    if args.out:
        write_binding(binding, args.out)
    if args.json:
        print(json.dumps(binding.to_dict(), indent=2))
    else:
        print(f"status       {binding.status}")
        print(f"address      {binding.address}")
        print(f"chain_id     {binding.chain_id}")
        print(f"component    {binding.component or '-'}")
        print(f"repository   {binding.repository}")
        print(f"commit       {binding.commit}")
        print(f"smoke_test   {binding.smoke_test}")
        print(f"reason       {binding.reason}")
        if binding.missing:
            print("missing      " + ", ".join(binding.missing))
    return 0 if binding.bound else 2


def cmd_deployment_check(args: argparse.Namespace) -> int:
    """Classify a deployment read-only: LIVE / NOT_DEPLOYED / STALE_SOURCE / UNKNOWN."""
    from .liveness import check_deployment_liveness

    result = check_deployment_liveness(
        args.address, args.rpc, chain_id=args.chain, at_block=args.block)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"status       {result.status}")
        print(f"reason       {result.reason}")
        truth = result.truth or {}
        if truth.get("address"):
            print(f"address      {truth.get('address')}")
        if truth.get("chain_id") is not None:
            print(f"chain_id     {truth.get('chain_id')}")
        if truth.get("code_size") is not None:
            print(f"code_size    {truth.get('code_size')}")
    return 0 if result.live else 2


def cmd_select_contract(args: argparse.Namespace) -> int:
    """Pick the contract whose declared selectors cover the deployment's dispatch.

    Read-only. A proxy dispatches nothing itself, so its implementation is read
    and named rather than guessed at. The selection is evidence for the next
    step, never a finding.
    """
    from .select_contract import select_contract, select_from_deployment

    if args.address:
        selection = select_from_deployment(
            args.source, args.address, chain=args.chain, rpc_url=args.rpc or None)
    elif args.runtime:
        try:
            code = Path(args.runtime).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"select-contract: {exc}", file=sys.stderr)
            return 2
        selection = select_contract(args.source, runtime_code=code, chain=args.chain)
    else:
        print("select-contract: pass --runtime FILE or --address 0x...",
              file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(selection.to_dict(), indent=2))
    else:
        print(selection.render())
    if selection.status == "MATCH":
        return 0
    if selection.status in {"BLOCKED", "NO_SOURCE"}:
        return 2
    return 1


def cmd_rpc(args: argparse.Namespace) -> int:
    """Resolve a usable free RPC endpoint, or report every candidate's health.

    Read-only: each candidate is probed with ``eth_chainId`` plus a block and
    balance read. ``--all`` is the diagnostic -- it says which public endpoints
    this host can actually use instead of assuming any of them work.
    """
    from .rpc import chain_id_for, probe_chain, probe_rpc, resolve_rpc

    if args.probe:
        ok, cid, err, block = probe_rpc(args.probe, timeout=args.timeout,
                                        deep=not args.shallow)
        payload = {"url": args.probe, "ok": ok, "chain_id": cid,
                   "block_number": block, "error": err}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            state = "usable" if ok else "unusable"
            print(f"{state:<9} chain {cid} block {block} {args.probe}")
            if err:
                print(f"reason    {err}")
        return 0 if ok else 2

    if args.all:
        entries = probe_chain(args.chain, timeout=args.timeout,
                              deep=not args.shallow)
        if args.json:
            print(json.dumps({"chain_id": chain_id_for(args.chain),
                              "endpoints": entries}, indent=2))
        else:
            for entry in entries:
                state = "OK  " if entry["matches"] else "--  "
                detail = entry["error"] or f"chain {entry['chain_id']} block {entry['block_number']}"
                print(f"{state} {entry['url']:<52} {detail}")
            usable = [e for e in entries if e["matches"]]
            print(f"\n{len(usable)} of {len(entries)} candidate(s) usable "
                  f"for chain {chain_id_for(args.chain) or '?'}")
        return 0 if any(e["matches"] for e in entries) else 2

    resolution = resolve_rpc(args.chain, explicit=args.rpc,
                             timeout=args.timeout, deep=not args.shallow,
                             use_cache=not args.no_cache)
    if args.json:
        print(json.dumps(resolution.to_dict(), indent=2))
    else:
        print(f"url          {resolution.url or '-'}")
        print(f"status       {'usable' if resolution.ok else 'unresolved'}")
        print(f"chain_id     {resolution.chain_id}")
        print(f"block_number {resolution.block_number}")
        print(f"source       {resolution.source or '-'}")
        if resolution.error:
            print(f"reason       {resolution.error}")
        for tried in resolution.tried:
            if not tried.get("ok"):
                print(f"  rejected   {tried.get('url') or '-'} "
                      f"[{tried.get('source')}] {tried.get('error', '')}")
    return 0 if resolution.ok else 2


def cmd_feasibility(args: argparse.Namespace) -> int:
    """Bind a certified witness to a live deployment at one pinned block.

    Read-only. FEASIBLE means the code path is present, the source is bound (when
    required) and the target holds the declared assets; INFEASIBLE means a
    precondition provably fails; UNKNOWN means a required read was unavailable.
    """
    from .feasibility import FeasibilitySpec, assess

    assets: list[tuple[str, str]] = []
    for raw in args.assets:
        name, _, address = raw.partition(":")
        if not name or not address:
            print(f"--asset must be NAME:0xADDRESS, got {raw!r}", file=sys.stderr)
            return 2
        assets.append((name, address))
    spec = FeasibilitySpec(
        chain=str(args.chain), at_block=args.at_block,
        target_name=args.name or args.address, target_address=args.address,
        chain_id=args.chain_id, assets=tuple(assets),
        required_selectors=tuple(args.selectors),
        require_verified_source=args.require_source)
    report = assess(spec, rpc_url=args.rpc or None)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"status       {report.status}")
        print(f"target       {spec.target_address} at block {spec.at_block}")
        for check in report.checks:
            print(f"  [{check.status}] {check.name}: {check.detail}")
        for asset in report.value_at_risk:
            print(f"  value      {asset.amount} {asset.name} ({asset.address})")
        for reason in report.reasons:
            print(f"  reason     {reason}")
    return (0 if report.status == "FEASIBLE"
            else 1 if report.status == "INFEASIBLE" else 2)


def cmd_live_state(args: argparse.Namespace) -> int:
    """Read a real on-chain event object (read-only) to seed a fork scenario.

    A synthetic probe proves a guard holds on a fabricated input; a real object
    (a live session, bid, or position) settles it against state the protocol
    actually created. This is read-only: no transaction is ever sent.
    """
    from .live_state import discover_objects
    from .rpc import resolve_rpc

    resolution = resolve_rpc(str(args.chain), explicit=args.rpc)
    if not resolution.url:
        print(f"could not resolve an RPC for chain {args.chain}: {resolution.error}",
              file=sys.stderr)
        return 2
    try:
        objects = discover_objects(
            resolution.url, args.address, args.topic,
            from_block=args.from_block, to_block=args.to_block, max_logs=args.max)
    except Exception as exc:  # noqa: BLE001 -- an unreadable log is a gap, not a pass
        print(f"could not read logs: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([obj.to_dict() for obj in objects], indent=2))
    else:
        print(f"objects      {len(objects)}")
        for index, obj in enumerate(objects):
            print(f"[{index}] block {obj.block} tx {obj.tx}")
            for position, topic in enumerate(obj.topics):
                print(f"    topic{position} {topic}")
            print(f"    data   {obj.data}")
    return 0 if objects else 1


def cmd_deployed(args: argparse.Namespace) -> int:
    """Verify a deployed contract's real on-chain facts (read-only).

    Reads runtime bytecode, hashes it, detects standard proxy patterns, and
    records the block/chain/time. Never sends a transaction. Exits non-zero when
    the contract could not be verified, so a caller fails closed.
    """
    from .deployed import verify_contract
    from .rpc import resolve_mainnet_rpc

    # Resolve a *live* endpoint (operator override -> keyless registry -> You.com
    # discovery -> probed fallback). Never assume a hardcoded URL is up.
    rpc = args.rpc or os.environ.get("BLACKHEART_ETH_RPC") or resolve_mainnet_rpc()
    if not rpc:
        print("no live RPC endpoint could be resolved for mainnet; supply --rpc or "
              "set BLACKHEART_ETH_RPC", file=sys.stderr)
        return 1
    result = verify_contract(
        args.address, rpc,
        at_block=args.block, detect_proxy=not args.no_proxy,
    )

    # Optional: fingerprint specific function signatures in the runtime bytecode.
    # A selector that merely occurs in the bytecode is *not* a callable function:
    # PUSH4 constants, error strings and ABI tables put 4-byte values there too.
    # The verdict reports dispatch-reachability, and keeps the raw substring hit
    # as a separate, weaker fact so a reader can see both.
    selectors: list[dict] = []
    if args.selectors:
        from .deployed import function_selector, selector_present
        from .deployed_selectors import analyse_selectors

        dispatch = analyse_selectors(result.code)
        by_sel = dispatch.by_selector()
        for sig in args.selectors.split(";"):
            sig = sig.strip()
            if not sig:
                continue
            sel = function_selector(sig)
            entry = by_sel.get(sel)
            selectors.append({
                "signature": sig,
                "selector": "0x" + sel,
                "reachable": bool(entry and entry.reachable),
                "status": entry.status if entry else "ABSENT",
                "present": selector_present(result.code, sel),
                "evidence": entry.evidence if entry else "no PUSH4 with this value",
            })

    if args.json:
        payload = result.to_dict()
        if selectors:
            payload["selectors"] = selectors
        print(json.dumps(payload, indent=2))
    else:
        print(f"address      {result.address}")
        print(f"rpc          {result.rpc_url}")
        print(f"chain_id     {result.chain_id}  block {result.block_number}")
        print(f"is_contract  {result.is_contract}  size {result.code_size} bytes")
        print(f"code_sha256  {result.code_sha256}")
        if result.eip7702_delegate:
            print(f"eip7702      delegates to {result.eip7702_delegate} (EOA, not a contract)")
        if result.proxy:
            print(f"proxy        {result.proxy_kind} -> {result.implementation or result.beacon}")
        if result.admin:
            print(f"admin        {result.admin}")
        for sel in selectors:
            mark = "present" if sel["present"] else "absent "
            print(f"selector     {sel['selector']}  {mark}  {sel['signature']}")
        for lim in result.limitations:
            print(f"limitation   {lim}")
        print(f"verified     {result.verified}")
    return 0 if result.verified else 1


def _monitor_rpc(args: argparse.Namespace) -> str:
    """The operator's explicit endpoint wins; otherwise resolve a *live* one.

    No endpoint is hardcoded here: the universal resolver probes candidates and
    returns only one that answered. ``DEFAULT_RPC`` remains the resolver's own
    last-resort fallback, so a fresh sandbox still works.
    """
    explicit = getattr(args, "rpc", None) or os.environ.get("BLACKHEART_ETH_RPC")
    if explicit:
        return explicit
    from .monitor import DEFAULT_RPC
    from .rpc import resolve_mainnet_rpc

    return resolve_mainnet_rpc() or DEFAULT_RPC


def cmd_research_deployed(args: argparse.Namespace) -> int:
    """Research a real deployed contract at a pinned block (read-only by default).

    Retrieval, proxy resolution and dispatch-reachability analysis are read-only.
    ``--execute`` additionally runs a sequence on an isolated local fork; nothing
    is ever broadcast. The command exits non-zero only when the target could not
    be retrieved at all -- an inconclusive investigation is not an error, but it
    is also never reported as a clean result.
    """
    from .deployed_experiment import run_deployed_experiment
    from .toolchain.enforce import CompatibilityError

    try:
        rec = run_deployed_experiment(
            args.experiment_id or f"deployed-{args.address[:10]}",
            address=args.address,
            block_number=args.block,
            rpc_urls=[args.rpc] if args.rpc else None,
            execute=args.execute,
            compatibility=args.compatibility,
        )
    except CompatibilityError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 -- an infrastructure crash is BLOCKED
        # A crashed retrieval or executor is not an investigation result. Report
        # it as blocked with the cause, and never let it read as "nothing found".
        print(f"research blocked: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    payload = rec.to_dict()
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        t = payload.get("target") or {}
        print(f"experiment   {payload['experiment_id']}")
        print(f"state        {payload['state']}")
        if t:
            print(f"chain_id     {t.get('chain_id')}  block {t.get('block_number')}")
            print(f"block_hash   {t.get('block_hash')}")
            print(f"code         {t.get('code_size')} bytes  sha256 {t.get('code_sha256')}")
            print(f"proxy        {t.get('is_proxy')}  logic {t.get('logic_address')}")
            d = t.get("dispatch") or {}
            print(f"selectors    {len(d.get('reachable') or [])} reachable, "
                  f"{len(d.get('present_only') or [])} present-only")
        if payload.get("blocked_reason"):
            print(f"blocked      {payload['blocked_reason']}")
        print(f"hypotheses   {len(payload.get('hypotheses') or [])}")
        for lim in payload.get("limitations") or []:
            print(f"limitation   {lim}")
    return 1 if rec.state == "BLOCKED" else 0


def cmd_monitor_targets(args: argparse.Namespace) -> int:
    """List the watched-contract registry (no network access)."""
    from .monitor import TARGETS

    if args.json:
        print(json.dumps([t.to_dict() for t in TARGETS], indent=2))
        return 0
    for t in TARGETS:
        proxy = " [proxy]" if t.proxy else ""
        print(f"{t.key:26} {t.chain_id:>3}  {t.address}{proxy}")
        print(f"{'':26} {t.kind:8} {t.name}")
        if t.note:
            print(f"{'':26} note: {t.note}")
    return 0


def _select_targets(keys: list[str] | None) -> tuple:
    from .monitor import TARGETS

    if not keys:
        return TARGETS
    wanted = set(keys)
    known = {t.key for t in TARGETS}
    unknown = wanted - known
    if unknown:
        raise SystemExit(f"unknown target key(s): {', '.join(sorted(unknown))}")
    return tuple(t for t in TARGETS if t.key in wanted)


def cmd_monitor_run(args: argparse.Namespace) -> int:
    """Poll targets and report deployed-code drift against a baseline (read-only)."""
    from .monitor import DriftKind, load_state, run_monitor, save_state

    rpc = _monitor_rpc(args)
    targets = _select_targets(args.targets)
    baseline = load_state(args.baseline) if args.baseline else None
    report, drifts = run_monitor(rpc, targets=targets, baseline=baseline)

    changed = [k for k, d in drifts.items()
               if d in (DriftKind.CODE_CHANGED, DriftKind.IMPL_CHANGED)]
    gaps = [k for k, d in drifts.items() if d == DriftKind.UNVERIFIED]

    if args.json:
        payload = report.to_dict()
        payload["drift"] = drifts
        payload["changed"] = changed
        payload["unverified"] = gaps
        print(json.dumps(payload, indent=2))
    else:
        print(f"rpc   {rpc}")
        print(f"when  {report.retrieved_at}")
        for obs in report.observations:
            drift = drifts[obs.key]
            mark = "!!" if drift in changed else "  "
            impl = f" -> {obs.implementation}" if obs.proxy and obs.implementation else ""
            print(f"{mark} {obs.key:26} {drift:16} blk {obs.block_number} "
                  f"fp {obs.fingerprint()[:18] or '(none)'}{impl}")
            for lim in obs.limitations:
                print(f"{'':29} limitation: {lim}")
        if changed:
            print(f"\nDRIFT in {len(changed)} target(s): {', '.join(changed)}")
            print("Investigate: re-diff deployed source vs audited HEAD and fork-test.")
        elif gaps:
            print(f"\nINCOMPLETE: {len(gaps)} target(s) unreadable: {', '.join(gaps)}")
            print("This is an RPC/availability gap, NOT a clean result. Retry.")
        else:
            print("\nno code drift detected")

    if args.save:
        save_state(report, args.save)
        if not args.json:
            print(f"saved baseline -> {args.save}")
    # 1 = code drift (investigate), 2 = could not read the chain (retry),
    # 0 = every target read and unchanged. A gap is never reported as clean.
    if changed:
        return 1
    return 2 if gaps else 0


def cmd_monitor_baseline(args: argparse.Namespace) -> int:
    """Write a pinned baseline of the current deployed code (read-only)."""
    from .monitor import run_monitor, save_state

    rpc = _monitor_rpc(args)
    report, _ = run_monitor(rpc)
    save_state(report, args.out)
    unverified = [o.key for o in report.observations if not o.verified]
    if args.json:
        print(json.dumps({"out": args.out, "observations": report.to_dict()["observations"],
                          "unverified": unverified}, indent=2))
    else:
        print(f"wrote baseline -> {args.out} ({len(report.observations)} targets)")
        if unverified:
            print(f"unverified (no code / RPC gap): {', '.join(unverified)}")
    # A baseline with unreadable targets is not a trustworthy baseline.
    return 2 if unverified else 0


def cmd_watch_targets(args: argparse.Namespace) -> int:
    """List the independent bounty watchlist (no network access)."""
    from .watch.registry import load_registry, write_target_records

    targets = load_registry(args.registry)
    if args.write:
        written = write_target_records(targets, args.write)
        if args.json:
            print(json.dumps({"written": written, "count": len(targets)}, indent=2))
        else:
            print(f"wrote {len(written) - 1} target record(s) + index -> {args.write}")
        return 0
    if args.json:
        print(json.dumps([t.to_dict() for t in targets], indent=2))
        return 0
    print(f"{len(targets)} independent target record(s)\n")
    for t in targets:
        perm = "PERMITTED" if t.submission_permitted else "monitor-only"
        print(f"{t.group} {t.slug:18} {t.program_status:24} {perm:12} "
              f"policy={len(t.policy_urls):2} repos={len(t.repos):2} contracts={len(t.contracts):2}")
        print(f"{'':20}{t.name}")
        if t.restrictions:
            print(f"{'':20}restriction: {t.restrictions[0]}")
    return 0


def cmd_watch_cycle(args: argparse.Namespace) -> int:
    """Run one hourly monitoring cycle (read-only) and write a durable report."""
    from .watch.cycle import CycleConfig, run_cycle
    from .watch.report import render_issue, render_status

    cfg = CycleConfig(
        state_dir=args.state,
        out_dir=args.out,
        registry_path=args.registry,
        targets=tuple(args.targets or ()),
        skip_policy=bool(getattr(args, "skip_policy", False)),
        skip_repos=bool(getattr(args, "skip_repos", False)),
        skip_contracts=bool(getattr(args, "skip_contracts", False)),
        max_repos=args.max_repos,
        max_policy=args.max_policy,
        max_contracts=args.max_contracts,
        timeout=args.timeout,
        dry_run=args.dry_run,
        email=bool(getattr(args, "email", False)),
        email_to=getattr(args, "email_to", ""),
        source_diff=not bool(getattr(args, "skip_source", False)),
        dedupe=bool(getattr(args, "dedupe", False)),
    )
    report = run_cycle(cfg)
    actions = None
    if getattr(args, "actions", False):
        from .watch.actions import rank_actions

        actions = rank_actions(report)
    if args.json:
        payload = report.to_dict()
        if actions is not None:
            payload["actions"] = [a.to_dict() for a in actions]
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(render_status(report))
        print()
        for tr in report.targets:
            if not tr.events and not tr.failures:
                continue
            statuses = ", ".join(sorted({l.status for l in tr.leads})) or "NO CHANGE"
            print(f"{tr.target.slug:18} {statuses}")
            for ev in tr.events:
                print(f"  - [{ev.kind}] {ev.component}: {ev.summary}")
            for failure in tr.failures:
                print(f"  ! {failure}")
        if report.warnings:
            print()
            for warning in report.warnings:
                print(f"warning: {warning}")
        if actions is not None:
            from .watch.actions import render_actions

            print()
            print(render_actions(actions))
        print()
        print(f"report -> {args.out}/reports/{report.cycle_id}.md")
    if getattr(args, "issue", False):
        print("\n--- issue body ---\n")
        print(render_issue(report))
    return report.exit_code


def cmd_watch_status(args: argparse.Namespace) -> int:
    """Show the durable state summary without touching the network."""
    from .watch.state import WatchState

    state = WatchState.load(args.state)
    summary = state.summary()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    print(f"state       {state.path}")
    for key in (
        "version", "cycles", "last_cycle_at", "targets_tracked",
        "policy_observations", "repo_observations", "contract_observations",
        "seen_events", "failing_sources",
    ):
        print(f"{key:20} {summary.get(key)}")
    if summary.get("warning"):
        print(f"warning             {summary['warning']}")
    return 0


def _recruit_candidate(args: argparse.Namespace):
    from .recruit import load_candidates

    slug = getattr(args, "slug", "")
    for candidate in load_candidates(registry=getattr(args, "registry", "") or "",
                                     file=getattr(args, "file", "") or "",
                                     group=getattr(args, "group", "") or ""):
        if candidate.slug == slug:
            return candidate
    return None


def cmd_recruit_list(args: argparse.Namespace) -> int:
    """Every program the registry or an operator file knows, and its scope shape."""
    from .recruit import load_candidates

    candidates = load_candidates(registry=getattr(args, "registry", "") or "",
                                 file=getattr(args, "file", "") or "",
                                 group=getattr(args, "group", "") or "")
    if getattr(args, "limit", 0):
        candidates = candidates[: args.limit]
    if args.json:
        print(json.dumps([c.to_dict() for c in candidates], indent=2))
        return 0
    for candidate in candidates:
        scope = (f"{len(candidate.repos)} repo(s)" if candidate.repos
                 else f"{len(candidate.contracts)} contract(s)" if candidate.contracts
                 else "no source scope")
        print(f"{candidate.slug:24} {candidate.program_status:14} {scope:14} "
              f"{len(candidate.policy_urls)} policy doc(s)")
    print(f"\n{len(candidates)} program(s); run `blackheart recruit plan --slug NAME` "
          "to decide one from its own policy")
    return 0


def cmd_recruit_plan(args: argparse.Namespace) -> int:
    """Decide whether one program may be worked on, from its own documents."""
    from .recruit import recruit_plan

    candidate = _recruit_candidate(args)
    if candidate is None:
        print(f"no program named {args.slug!r} in the registry or file", file=sys.stderr)
        return 2
    decision = recruit_plan(candidate)
    if args.json:
        print(json.dumps(decision.to_dict(), indent=2))
    else:
        print(f"{decision.slug}: {decision.status} ({decision.permission})")
        policy = decision.policy or {}
        if policy.get("url"):
            print(f"  policy: {policy['url']} sha256:{str(policy.get('sha256', ''))[:16]}")
        if decision.target:
            print(f"  target: {decision.target}")
        for reason in decision.reasons:
            print(f"  - {reason}")
    if getattr(args, "out", ""):
        from pathlib import Path

        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "decision.json").write_text(json.dumps(decision.to_dict(), indent=2),
                                           encoding="utf-8")
    return 0 if decision.ready else 2


def cmd_recruit_run(args: argparse.Namespace) -> int:
    """Plan, materialize the in-scope repository read-only, and run the mission."""
    from .recruit import recruit_run

    candidate = _recruit_candidate(args)
    if candidate is None:
        print(f"no program named {args.slug!r} in the registry or file", file=sys.stderr)
        return 2
    out = args.out or f"research/recruit/{candidate.slug}"
    result = recruit_run(candidate, out_dir=out, contract=args.contract,
                         severity=args.severity, protocol=args.protocol,
                         time_budget=args.time_budget,
                         allow_unscanned=tuple(args.allow_unscanned or ()))
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"{result.decision.slug}: {result.status} "
              f"({result.decision.permission})")
        for reason in result.decision.reasons:
            print(f"  - {reason}")
        if result.source is not None and result.source.ok:
            print(f"  source: {result.source.repo} @ {result.source.commit[:12]} "
                  f"({result.source.files} files, sha256 {result.source.digest[:16]})")
        if result.corpus:
            print(f"  corpus: {result.corpus.get('state')} "
                  f"({result.corpus.get('issues')} known issue(s))")
        if result.mission:
            print(f"  mission: {result.mission.get('status')} "
                  f"finding {result.mission.get('finding_id')} "
                  f"({result.mission.get('finding_status')})")
            if result.mission.get("determination"):
                print(f"  payable: {result.mission['determination']} "
                      f"({result.mission['disposition']})")
                for blocker in result.mission.get("blockers", []):
                    print(f"  blocker: {blocker}")
        for note in result.notes:
            print(f"  note: {note}")
        print(f"artifacts: {result.artifacts.get('recruit_json', out)}")
    # A run that stopped at BLOCKED/INCOMPLETE produced no determination.
    return 0 if result.worked and result.status not in {"BLOCKED", "INCOMPLETE"} else 2


def cmd_watch_discover(args: argparse.Namespace) -> int:
    """Find NEW candidate targets before they trend (read-only, no testing)."""
    from .watch.discover import (
        DEFAULT_SOURCES,
        DiscoveryConfig,
        SourceSpec,
        render_discovery,
        run_discovery,
        write_discovery,
    )

    specs: list[SourceSpec] = list(DEFAULT_SOURCES)
    only = tuple(args.sources or ())

    mapping: dict[str, str] = {}
    for pair in args.map or ():
        field_name, _, key = pair.partition("=")
        if field_name and key:
            mapping[field_name.strip()] = key.strip()

    for feed in args.feed or ():
        venue, _, url = feed.partition("=")
        if not url:
            print(f"watch discover: --feed needs NAME=URL, got {feed!r}", file=sys.stderr)
            return 2
        specs.append(SourceSpec(
            "feed", url, kind=args.feed_kind, venue=venue or "feed",
            authorization=args.feed_authorization, mapping=dict(mapping),
        ))
    for rss in args.rss or ():
        venue, _, url = rss.partition("=")
        if not url:
            print(f"watch discover: --rss needs NAME=URL, got {rss!r}", file=sys.stderr)
            return 2
        specs.append(SourceSpec(
            "rss", url, kind=args.rss_kind, venue=venue or "rss",
            authorization=args.rss_authorization,
        ))

    if only:
        specs = [spec for spec in specs if spec.source in only]

    fetcher = None
    if args.no_network:
        from .watch.discover import DiscoveryError

        def _local_fetch(url: str) -> str:
            if url.startswith(("http://", "https://")):
                raise DiscoveryError(f"--no-network refuses remote URL {url}")
            return Path(url).read_text(encoding="utf-8")

        fetcher = _local_fetch

    config = DiscoveryConfig(
        sources=tuple(specs),
        ledger_path=args.ledger,
        out_dir=args.out,
        registry_path=args.registry,
        max_age_days=args.max_age_days,
        min_tvl_usd=args.min_tvl,
        min_stars=args.min_stars,
        timeout=args.timeout,
        live=not args.no_network,
        dry_run=args.dry_run,
    )
    report = run_discovery(config, fetch_text=fetcher)
    if not args.dry_run:
        write_discovery(report, args.out)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(render_discovery(report))
        if not args.dry_run:
            print(f"report -> {args.out}/NEW-CANDIDATES.md")
    return report.exit_code


def cmd_scoreboard(args: argparse.Namespace) -> int:
    """The honest funnel: candidates -> submitted -> accepted -> paid.

    Candidate counts come from the bounty evaluation ledger; the external facts
    come from an append-only outcome ledger. A zero denominator renders as ``—``,
    never ``0%``. Nothing here submits or decides eligibility.
    """
    from .scoreboard import Scoreboard, render_scoreboard

    board = Scoreboard(args.root)
    sub = getattr(args, "scoreboard_command", None)
    if sub == "record":
        outcome = None
        record_ref = getattr(args, "record", "")
        if record_ref:
            from .bounty import CandidateRecord, gate_candidate

            try:
                record = CandidateRecord.from_dict(
                    json.loads(Path(record_ref).read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                print(f"scoreboard: cannot read candidate record: {exc}", file=sys.stderr)
                return 2
            if getattr(args, "dedupe", False):
                from .bounty.dedupe import dedupe_candidate
                from .intelligence import QueryCache, SearchRouter, default_cache_dir

                cache = None if getattr(args, "no_cache", False) else QueryCache(
                    getattr(args, "cache", "") or default_cache_dir(),
                    ttl=getattr(args, "ttl", 86400))
                dedupe_candidate(record, searcher=SearchRouter(), cache=cache,
                                 allow_fallback=getattr(args, "allow_fallback", True),
                                 assume_known=getattr(args, "assume_known", False))
            outcome = gate_candidate(record)
        try:
            event = board.record(args.finding, args.program, args.event,
                                 amount=args.amount, currency=args.currency,
                                 note=args.note, gate_outcome=outcome)
        except ValueError as exc:
            print(f"scoreboard: {exc}", file=sys.stderr)
            return 2
        if outcome is not None:
            print(f"gate {outcome.disposition} ({outcome.determination})")
        print(f"recorded {event.event} for {event.finding_id} ({event.program})")
        return 0
    if sub == "verify":
        result = board.verify()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"integrity  {result.get('status')}  "
                  f"checked={result.get('checked')} ok={result.get('ok')}")
            for reason in result.get("reasons") or []:
                print(f"  reason   {reason}")
        return 0 if result.get("ok") else 1
    funnel = board.funnel(bounty_dir=args.bounty)
    if args.json:
        print(json.dumps(funnel, indent=2))
    else:
        print(render_scoreboard(funnel))
    return 0


def cmd_watch_selftest(args: argparse.Namespace) -> int:
    """Real-network smoke test: one official policy, one repo, one contract.

    This is the honest demonstration that the clients work against public
    sources. It reports PASS / INCOMPLETE and never fabricates a success.
    """
    from .watch.fetch import GitHubClient, HttpFetcher, RpcClient
    from .watch.registry import load_registry

    targets = load_registry(args.registry)
    checks: list[dict] = []

    policy_target = next((t for t in targets if t.policy_urls), None)
    if policy_target:
        ref = policy_target.policy_urls[0]
        res = HttpFetcher(timeout=args.timeout, retries=1).fetch(ref.url)
        checks.append({
            "check": "policy",
            "target": policy_target.slug,
            "source": ref.url,
            "ok": res.ok,
            "detail": f"HTTP {res.status}, {res.bytes} bytes, sha256 {res.text_sha256[:16]}"
            if res.ok else res.error,
        })
    repo_target = next((t for t in targets if t.repos), None)
    if repo_target:
        ref = repo_target.repos[0]
        res = GitHubClient(timeout=args.timeout, retries=1).repo(ref.repo)
        checks.append({
            "check": "github",
            "target": repo_target.slug,
            "source": f"https://github.com/{ref.repo}",
            "ok": res.ok,
            "detail": (
                f"default_branch={res.data.get('default_branch')} "
                f"pushed_at={res.data.get('pushed_at')}"
                if res.ok and isinstance(res.data, dict) else res.error
            ),
        })
    contract_target = next((t for t in targets if t.contracts), None)
    obs = None
    if contract_target:
        ref = contract_target.contracts[0]
        obs = RpcClient(timeout=args.timeout).observe(ref)
        checks.append({
            "check": "contract",
            "target": contract_target.slug,
            "source": ref.provenance or ref.address,
            "ok": obs.ok,
            "detail": (
                f"chain {obs.chain_id} block {obs.block_number} "
                f"fingerprint {obs.fingerprint[:18]} proxy={obs.proxy}"
                if obs.ok else obs.error
            ),
        })
    if contract_target and obs is not None and obs.ok:
        from .watch.source import SourceClient

        address = obs.implementation if obs.proxy and obs.implementation else ref.address
        bundle = SourceClient(timeout=args.timeout).fetch(obs.chain_id, address)
        checks.append({
            "check": "verified_source",
            "target": contract_target.slug,
            "source": bundle.url,
            "ok": bundle.ok,
            "detail": (
                f"{bundle.status} match={bundle.match} files={len(bundle.files)} "
                f"compiler={bundle.compiler_version}"
                if bundle.ok else f"{bundle.status}: {bundle.error}"
            ),
        })
    passed = sum(1 for c in checks if c["ok"])
    state = "PASS" if checks and passed == len(checks) else "INCOMPLETE"
    payload = {"state": state, "passed": passed, "total": len(checks), "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"selftest {state} ({passed}/{len(checks)})")
        for c in checks:
            print(f"  [{'ok' if c['ok'] else 'GAP'}] {c['check']:9} {c['target']:12} {c['detail']}")
        if state != "PASS":
            print("A gap is not a clean result; retry or fix the source.")
    return 0 if state == "PASS" else 2


def cmd_version(args: argparse.Namespace) -> int:
    """The installed version, interpreter and package root."""
    import platform

    payload = {
        "name": "blackheart",
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "executable": sys.executable,
        "root": str(Path(__file__).resolve().parent.parent),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"blackheart {payload['version']} (python {payload['python']}, {payload['platform']})")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    """A compact product summary: counts, capability headline and paths."""
    import platform

    from .capability import CAPABILITIES, as_dict
    from .invariants import TARGET_SPECS
    from .objectives import _OBJECTIVE_CATALOG

    parser = build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    caps = as_dict()
    counts = {status: sum(1 for c in CAPABILITIES if c.status == status)
              for status in ("yes", "partial", "no")}
    payload = {
        "name": "blackheart",
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "root": str(Path(__file__).resolve().parent.parent),
        "commands": len(sub.choices),
        "objective_categories": len(_OBJECTIVE_CATALOG),
        "executable_targets": len(TARGET_SPECS),
        "capabilities": {"total": len(CAPABILITIES), **counts},
        "can_find_payable_bug_unaided": caps["can_find_payable_bug_unaided"],
        "paths": {
            "findings": str(Path.cwd() / "research/private/findings"),
            "evidence": str(Path.cwd() / "research/private/evidence"),
            "reports": str(Path.cwd() / "research/private/reports"),
        },
        "docs": {
            name: (
                str(path) if path.is_file()
                else f"https://github.com/itzebe/blackheart/blob/main/docs/{path.name}"
            )
            for name, path in (
                ("quickstart", Path(__file__).resolve().parent.parent / "docs/QUICKSTART.md"),
                ("capabilities", Path(__file__).resolve().parent.parent / "docs/CAPABILITIES.md"),
                ("doctrine", Path(__file__).resolve().parent.parent / "docs/DOCTRINE.md"),
            )
        },
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"BLACKHEART {payload['version']}  (python {payload['python']})")
        print(f"root: {payload['root']}")
        print(f"{payload['commands']} commands | {payload['objective_categories']} objective "
              f"categories | {payload['executable_targets']} executable targets")
        print(f"capabilities: {counts['yes']} yes, {counts['partial']} partial, {counts['no']} no")
        print("Can it find a payable bug unaided? "
              f"{'Yes' if payload['can_find_payable_bug_unaided'] else 'No'}")
        print(f"findings: {payload['paths']['findings']}")
        print("next: blackheart guide | blackheart doctor | blackheart demo")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    """Scaffold a workspace whose authorization record fails closed."""
    from .product import scaffold

    result = scaffold(args.dir, force=args.force)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"workspace: {result['root']}")
        if result["created"]:
            print("created: " + ", ".join(result["created"]))
        if result["kept"]:
            print("kept (use --force to replace): " + ", ".join(result["kept"]))
        print("next:")
        for step in result["next"]:
            print(f"  - {step}")
    return 0


@_fixture_command
def cmd_demo(args: argparse.Namespace) -> int:
    """Run the offline reference pipeline: fuzz -> finding -> SARIF -> baseline."""
    from .product import run_demo

    result = run_demo(args.dir, runs=args.runs, steps=args.steps)
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    elif result.get("ok"):
        print(f"demo: {result['root']}")
        print(f"  finding: {result['finding_id']} [{result['verdict']}]")
        print(f"  sequence: {' -> '.join(result['sequence'])}")
        print(f"  guarded twin failures: {result['guarded_failures']}")
        print(f"  SARIF: {result['sarif']}")
        print(f"  baseline: {result['baseline']} ({result['diff']})")
    else:
        print(f"demo failed: {result.get('reason')}", file=sys.stderr)
        for error in result.get("errors") or []:
            print(f"  - {error}", file=sys.stderr)
    return 0 if result.get("ok") else 1


def cmd_guide(args: argparse.Namespace) -> int:
    """Grouped command list, so the large command surface is navigable."""
    from .product import render_guide

    parser = build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    helps = {
        action.dest: (action.help or "")
        for action in getattr(sub, "_choices_actions", [])
        if getattr(action, "dest", None)
    }
    print(render_guide(helps))
    return 0


@_fixture_command
def cmd_doctor(args: argparse.Namespace) -> int:
    """Portability and health check: python, package, agents/skills, forge, registry."""
    import sys

    from .invariants import TARGET_SPECS

    root = Path(__file__).resolve().parent.parent
    checks: list[tuple[str, bool, str]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(("python>=3.11", py_ok, sys.version.split()[0]))

    agents = sorted(p.stem for p in (root / "agents").glob("*.md")) if (root / "agents").is_dir() else []
    skills = sorted(p.parent.name for p in (root / "skills").glob("*/SKILL.md")) if (root / "skills").is_dir() else []
    checks.append(("agents>=14", len(agents) >= 14, f"{len(agents)} agents"))
    checks.append(("skills>=5", len(skills) >= 5, f"{len(skills)} skills"))

    checks.append(("targets>=10", len(TARGET_SPECS) >= 10, f"{len(TARGET_SPECS)} executable targets"))

    # Attack-class coverage is a *hard* health property, not a setup step: a
    # category with no executable model is invisible to every search strategy, so
    # an unmodelled category means the engine is structurally blind to a class it
    # claims to pursue. It must fail the doctor, not warn.
    from .invariants.coverage import coverage_summary

    cov = coverage_summary()
    checks.append((
        "attack-class coverage",
        cov["unmodelled"] == 0,
        f"{cov['modelled']}/{cov['categories']} categories modelled"
        + (f" (gaps: {', '.join(cov['unmodelled_categories'])})" if cov["unmodelled"] else ""),
    ))

    # The bug-class ledger is the denominator for the bug-type axis: a class with
    # no row is a class nobody counts. An inconsistent ledger claims coverage the
    # code does not have, so it must fail the doctor, not warn.
    from . import taxonomy

    try:
        taxonomy.validate()
        ledger_ok, ledger_detail = True, "consistent"
    except RuntimeError as exc:  # pragma: no cover - defensive
        ledger_ok, ledger_detail = False, str(exc)[:200]
    tax = taxonomy.counts()
    checks.append((
        "bug-class ledger",
        ledger_ok,
        f"{tax['total']} classes: {tax['MODELLED']} modelled, {tax['LEAD']} lead, "
        f"{tax['NAMED_GAP']} named gaps"
        + ("" if ledger_ok else f" -- {ledger_detail}"),
    ))

    # The bug-class ledger is measured against a live incident corpus. A technique
    # the corpus names and the ledger does not place is a class the engine claims
    # not to know -- the deepest way to miss a bug. Offline, from the shipped
    # snapshot, so CI enforces it without a network call.
    from .taxonomy.feed import recorded_report

    feed = recorded_report()
    checks.append((
        "incident classes reconciled",
        not feed.missing,
        f"{len(feed.rows)} technique(s): {len(feed.by('PLACED'))} placed, "
        f"{len(feed.by('DECLARED'))} declared out of scope"
        + (f" (missing: {', '.join(r.technique for r in feed.missing)})"
           if feed.missing else ""),
    ))

    # Every construct the model can refuse must name the remedy that reads it. A
    # construct with no remedy is a gap the engine cannot even escalate, which is
    # the shape of a silent miss.
    from .escalation import unremedied_constructs

    unremedied = unremedied_constructs()
    checks.append((
        "every model gap has a remedy",
        not unremedied,
        f"{len(unremedied)} construct(s) with no engine or front end"
        + (f": {', '.join(unremedied)}" if unremedied else ""),
    ))

    from .attackdb import verify_all_chains

    chain_report = verify_all_chains()
    checks.append((
        "executable chains verify",
        chain_report["passed"] == chain_report["total"],
        f"{chain_report['passed']}/{chain_report['total']} chains break vuln, hold guarded",
    ))

    # The operator's word must be universal: it reaches every agent and the
    # mindset/adversarial skills. A layer that lacks it would second-guess a clear
    # instruction into a summary, so a missing layer is a hard failure.
    agent_docs = sorted((root / "agents").glob("*.md"))
    agents_with_rule = [p for p in agent_docs
                        if "## The operator's word" in p.read_text(encoding="utf-8")]
    skill_docs = sorted((root / "skills").glob("*/SKILL.md"))
    skills_with_rule = [p for p in skill_docs
                        if "## The operator's word" in p.read_text(encoding="utf-8")]
    op_ok = (len(agents_with_rule) == len(agent_docs) and len(skill_docs) > 0
             and len(skills_with_rule) == len(skill_docs))
    checks.append((
        "operator's word universal",
        op_ok,
        f"{len(agents_with_rule)}/{len(agent_docs)} agents, "
        f"{len(skills_with_rule)}/{len(skill_docs)} skills",
    ))

    # Language-aware tooling must be universal for the same reason: a tool aimed at
    # the wrong language reports nothing, and the silence is read as "no findings".
    # A missing registry entry, policy document, or agent bar is a hard failure.
    from .doctrine import LANGUAGE_AWARE_POLICY
    from .toolchain import TOOLCHAINS

    agents_with_bar = [p for p in agent_docs
                       if "## The language bar" in p.read_text(encoding="utf-8")]
    policy_doc = root / "docs" / "SECURITY_TOOL_COMPATIBILITY.md"
    registry_ok = bool(TOOLCHAINS) and all(
        chain.verified_at and chain.tools
        and all(t.official_docs.startswith("https://") for t in chain.tools)
        for chain in TOOLCHAINS
    )
    gate_fields = LANGUAGE_AWARE_POLICY.get("pre_execution_gate", {}).get("fields", [])
    lang_ok = (registry_ok and bool(gate_fields)
               and len(agents_with_bar) == len(agent_docs) and policy_doc.is_file())
    checks.append((
        "language-aware tooling universal",
        lang_ok,
        f"{len(agents_with_bar)}/{len(agent_docs)} agents, "
        f"{len(TOOLCHAINS)} languages registered, "
        f"{len(gate_fields)} gate fields, policy doc "
        f"{'present' if policy_doc.is_file() else 'MISSING'}",
    ))

    # The .openhands discovery layout must be *functional* for OpenHands to load
    # the project's own skills and agents. Merely existing is not enough: a stale
    # link, an empty directory, or a link that no longer resolves leaves OpenHands
    # unable to discover anything, so we check the layout actually resolves to a
    # non-empty skills/agents tree.
    disc_skills = root / ".openhands" / "skills"
    disc_agents = root / ".openhands" / "agents"
    disc_ok = (disc_skills.is_dir() and any(disc_skills.iterdir())
               and disc_agents.is_dir() and any(disc_agents.iterdir()))
    if disc_ok:
        disc_detail = "present and resolvable"
    elif not (disc_skills.exists() or disc_agents.exists()):
        disc_detail = "missing (run: blackheart provision)"
    else:
        disc_detail = "present but empty or broken (re-run: blackheart provision)"
    checks.append(("openhands discovery layout", disc_ok, disc_detail))
    from .targets import FORK_TARGETS, is_fetched

    checks.append(("fork targets>=1", len(FORK_TARGETS) >= 1,
                   f"{len(FORK_TARGETS)} real-target harness(es)"))
    fetched = sum(1 for t in FORK_TARGETS if is_fetched(t))
    checks.append(("fork source fetched", fetched == len(FORK_TARGETS),
                   f"{fetched}/{len(FORK_TARGETS)} (run: blackheart fork fetch)"))

    from .engines.solidity.base import resolve_tool
    from .readiness import check_toolchain

    forge_paths = resolve_tool("forge")
    checks.append(("forge resolvable", forge_paths is not None,
                   forge_paths.binary if forge_paths else "not found (install.sh --core)"))

    # A registry is a historical claim. Resolve the required binaries now so a
    # stale "functional" row can never make a broken installation look ready.
    toolchain = check_toolchain()
    if toolchain.ready:
        toolchain_detail = (
            f"{len(toolchain.required)}/{len(toolchain.required)} required present"
        )
        if toolchain.recommended_missing:
            toolchain_detail += (
                "; full-run tools missing: " + ", ".join(toolchain.recommended_missing)
            )
    else:
        toolchain_detail = "missing: " + ", ".join(toolchain.missing)
    checks.append(("toolchain binaries present", toolchain.ready, toolchain_detail))

    # External intelligence is how a mission finds the RPC and address of a live
    # target. You.com is the primary, structured provider; the keyless
    # fallbacks and the keyless chain registry keep discovery working without it,
    # so a missing key is a setup warning, not a hard failure.
    try:
        from .intelligence.providers import ProviderRegistry

        statuses = ProviderRegistry().status(probe=False)
        by_name = {s.name: s for s in statuses}
        yc = by_name.get("you.com")
        # A probe is deliberately skipped here: the doctor reports whether a key
        # is configured, not whether the provider is live. `available` folds in a
        # liveness result that `probe=False` never produced, so it would always
        # read as unconfigured.
        intel_ok = bool(yc and yc.key_present)
        checks.append(("intel you.com configured", intel_ok,
                       "key present" if intel_ok else "YDC_API_KEY not set "
                       "(keyless fallback + chain registry still work)"))
    except Exception as exc:  # pragma: no cover - defensive
        checks.append(("intel you.com configured", False, f"unavailable: {exc}"))

    reg_path = Path(args.registry)
    # `blackheart tools verify` without --out writes a repo-local registry, while
    # the global install writes one under $BLACKHEART_HOME. Accept either so the
    # documented setup step actually satisfies the doctor instead of reporting a
    # false "setup incomplete".
    if not reg_path.exists():
        for alt in (root / "research/private/tools/registry.json",):
            if alt.exists():
                reg_path = alt
                break
    if reg_path.exists():
        try:
            data = json.loads(reg_path.read_text(encoding="utf-8"))
            tools = data.get("tools", [])
            functional = [t for t in tools if t.get("status") == "functional"]
            checks.append(("toolchain functional>0", len(functional) > 0,
                           f"{len(functional)}/{len(tools)} functional"))
        except Exception as exc:  # pragma: no cover - defensive
            checks.append(("toolchain registry readable", False, str(exc)))
    else:
        checks.append(("toolchain registry present", False, f"{reg_path} (run: tools verify)"))

    payload = [{"check": c, "ok": ok, "detail": d} for c, ok, d in checks]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    # Hard failures are things that make the *engine itself* unusable and cannot
    # be explained by a setup step. The discovery layout is created by install.sh /
    # `blackheart provision`, and forge/registry/fork source are post-install
    # state, so those are reported as setup warnings rather than hard failures.
    setup_checks = {
        "openhands discovery layout", "forge resolvable", "toolchain binaries present",
        "toolchain registry present", "fork source fetched", "intel you.com configured",
    }
    hard = [c for c, ok, _ in checks if not ok and c not in setup_checks]
    pending = [c for c, ok, _ in checks if not ok and c in setup_checks]
    if getattr(args, "require_toolchain", False) and not toolchain.ready:
        # An explicit source run asked for a real toolchain. At that point a
        # missing compiler is not a setup warning; it is a hard refusal.
        if "toolchain binaries present" not in hard:
            hard.append("toolchain binaries present")
        pending = [c for c in pending if c != "toolchain binaries present"]
    status = "unhealthy" if hard else ("setup_incomplete" if pending else "healthy")

    if getattr(args, "json", False):
        print(json.dumps({
            "status": status,
            "hard": hard,
            "pending": pending,
            "checks": payload,
        }, indent=2))
    else:
        for name, ok, detail in checks:
            print(f"  [{'ok' if ok else '!!'}] {name:26} {detail}")
        if hard:
            print(f"\nissues: {', '.join(hard)}")
        elif pending:
            # Never print a bare "healthy" when setup steps are still outstanding --
            # that would falsely report a ready installation.
            print(f"\nengine healthy; setup incomplete: {', '.join(pending)}")
            print("run `blackheart provision` and `install.sh --core` to finish setup")
        else:
            print("\nhealthy")

    if hard:
        return 1
    return 0


@_fixture_command
def cmd_demonstrate(args: argparse.Namespace) -> int:
    from .demonstrations import run_class_demonstration

    summary = run_class_demonstration(
        args.workdir, pair=args.pair, runs=args.runs, steps_per_run=args.steps, seed=args.seed
    )
    print(f"pair={summary['pair']} status={summary['status']}")
    print(f"  vulnerable_failures={summary['vulnerable_failures']} "
          f"guarded_failures={summary['guarded_failures']}")
    if summary.get("finding"):
        f = summary["finding"]
        print(f"  finding={f['finding_id']} classification={f['classification']} "
              f"submission_ready={summary['submission_ready']}")
        print(f"  report={summary['report_path']}")
    else:
        print("  no attacker-reachable counterexample on this model")
    return 0


@_fixture_command
def cmd_adversarial(args: argparse.Namespace) -> int:
    """Run the multi-engine adversarial harness and print the verdicts."""
    from .adversarial import run_adversarial_engagement

    summary = run_adversarial_engagement(args.workdir, run_slow_engines=not args.fast)
    for name, res in summary["engines"].items():
        status = "missing" if not res["available"] else f"rc={res['returncode']}"
        print(f"  {name:16} {status:8} {res['facts']}")
    print("\nverdicts:")
    for k, v in summary["verdicts"].items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    print(f"\nverification={summary['verification'].get('classification')}")
    print(f"summary={args.workdir}/adversarial-engagement-summary.json")
    return 0


@_fixture_command
def cmd_chain(args: argparse.Namespace) -> int:
    """List or execute the executable attack-chain database."""
    from .attackdb import all_chains, get_chain, run_chain, run_chain_control

    if args.list or not args.run:
        for c in all_chains():
            print(f"  {c.chain_id:38} {c.target:20} -> {c.invariant}")
        print(f"\n{len(all_chains())} executable chains (run one with --run <id>)")
        return 0

    try:
        spec = get_chain(args.run)
    except KeyError as exc:
        print(f"error: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return 2
    vuln = run_chain(args.run)
    control = run_chain_control(args.run)
    payload = {
        "chain_id": spec.chain_id,
        "title": spec.title,
        "hypothesis": spec.hypothesis,
        "invariant": spec.invariant,
        "vulnerable": vuln.to_dict(),
        "guarded": control.to_dict(),
        "verified": vuln.targeted_invariant_broke and not control.broke,
    }
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"chain={spec.chain_id}  invariant={spec.invariant}")
    print(f"  vulnerable[{spec.target}]: broke={vuln.broke} "
          f"targeted={vuln.targeted_invariant_broke} reachable={vuln.attacker_reachable}")
    print(f"  guarded[{spec.guarded_target}]: broke={control.broke}")
    print(f"  verified={payload['verified']}")
    return 0 if payload["verified"] else 1


@_fixture_command
def cmd_regress(args: argparse.Namespace) -> int:
    """Run the fuzzer and emit a deterministic regression test per failure."""
    from .regress import emit_from_fuzz_report

    target = _make_target(args.target)
    cfg = FuzzConfig(runs=args.runs, steps_per_run=args.steps, seed=args.seed)
    report = StatefulFuzzer(target, cfg).run()
    paths = emit_from_fuzz_report(report, args.target, args.out)
    print(f"target={args.target} runs={report.runs} failures={len(report.failures)}")
    if not paths:
        print("no invariant failures found; no regression test emitted")
        return 0
    for p in paths:
        print(f"  wrote {p}")
    return 0


def cmd_forge_gen(args: argparse.Namespace) -> int:
    """Render a runnable Foundry test from an executable chain."""
    from .foundry import default_out_path, write_foundry_test

    harness = Path(args.harness)
    out = Path(args.out) if args.out else default_out_path(args.chain, harness)
    path = write_foundry_test(args.chain, out)
    print(f"wrote {path}")
    print("run with: cd harnesses/erc4626 && forge test --match-contract GeneratedPoC -vv")
    return 0


def cmd_scope(args: argparse.Namespace) -> int:
    """Record and inspect dated engagement-authorization evidence."""
    from .scope import check_asset, load_record, record_authorization

    # Pattern-match mode: a deterministic scope decision for one asset against
    # explicit allow/exclude patterns (no record file needed).
    if args.allow:
        from .authz.scope_matcher import ScopeMatcher, ScopePatternError

        if not args.asset:
            print("--allow requires --asset (the URL/host to match)", file=sys.stderr)
            return 2
        try:
            matcher = ScopeMatcher(allow=args.allow, exclude=args.exclude or [],
                                   excluded_classes=args.excluded_class or [])
        except ScopePatternError as exc:
            print(f"invalid scope pattern: {exc}", file=sys.stderr)
            return 2
        decision = matcher.explain(args.asset)
        payload = decision.to_dict()
        if args.excluded_class:
            payload["excluded_classes"] = args.excluded_class
            payload["class_allowed"] = {
                c: matcher.is_class_allowed(c) for c in args.excluded_class
            }
        print(json.dumps(payload, indent=2))
        return 0 if decision.in_scope else 2

    if args.check:
        rec = load_record(args.check)
        decision = check_asset(rec, args.asset)
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 2

    rec = load_record(args.file)
    summary = record_authorization(
        rec, registry_path=args.registry, evidence_root=args.evidence
    )
    print(json.dumps(summary, indent=2, default=str))
    print(f"\nauthorized assets: {summary['authorized_assets'] or 'NONE'}")
    return 0


def cmd_eligibility_evaluate(args: argparse.Namespace) -> int:
    """Rank candidate programs by the mission's eligibility gate."""
    from .eligibility import load_programs, rank_programs

    verdicts = rank_programs(load_programs(args.file))
    out = [v.to_dict() for v in verdicts]
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    viable = [v.program for v in verdicts if v.viable]
    print(f"\nviable programs: {viable or 'NONE'}")
    return 0 if viable else 2


def cmd_eligibility_to_scope(args: argparse.Namespace) -> int:
    """Emit the AuthorizationRecord for the selected (default: top) viable program."""
    from .eligibility import evaluate, load_programs, to_authorization_record

    programs = load_programs(args.file)
    if args.program:
        matches = [p for p in programs if p.program == args.program]
        if not matches:
            print(f"no program named {args.program!r} in {args.file}", file=sys.stderr)
            return 2
        chosen = matches[0]
    else:
        viable = [p for p in programs if evaluate(p).viable]
        if not viable:
            print("no viable program to emit; fix the eligibility facts first", file=sys.stderr)
            return 2
        chosen = viable[0]

    verdict = evaluate(chosen)
    if not verdict.viable:
        print(
            f"refusing to emit a scope record for {chosen.program!r}: "
            + "; ".join(verdict.blockers),
            file=sys.stderr,
        )
        return 2
    rec = to_authorization_record(chosen)
    Path(args.out).write_text(json.dumps(rec.to_dict(), indent=2), encoding="utf-8")
    print(json.dumps(verdict.to_dict(), indent=2))
    print(f"\nwrote authorization record -> {args.out}")
    return 0


def cmd_conformance(args: argparse.Namespace) -> int:
    """Passively check documented HyperCore invariants against public info reads."""
    from .hyperliquid_audit import audit_borrow_lend, audit_outcome_books, fetch_info

    base = args.base.rstrip("/")
    fetch = lambda body: fetch_info(base, body)
    anomalies = []
    if not args.books_only:
        anomalies += audit_borrow_lend(fetch)
    if not args.ledger_only:
        anomalies += audit_outcome_books(fetch, limit=args.limit)

    findings = [a for a in anomalies if a.severity != "info"]
    infos = [a for a in anomalies if a.severity == "info"]
    print(f"base={base} anomalies={len(anomalies)} "
          f"(findings={len(findings)} info={len(infos)})")
    for a in anomalies:
        print(f"  [{a.severity}] {a.invariant} @ {a.surface}: {a.detail}")
    if not anomalies:
        print("  all documented invariants hold on the sampled data")
    return 0


def cmd_agents_verify(args: argparse.Namespace) -> int:
    """Verify skills/agents are discoverable through the real agent-server."""
    from .agentverify import verify_agents

    root = Path(__file__).resolve().parent.parent
    result = verify_agents(root)
    if args.out:
        Path(args.out).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    print(json.dumps(result.to_dict(), indent=2))
    if not result.available:
        print(f"\nUNAVAILABLE: {result.reason}", file=sys.stderr)
        return 2
    if not result.ok():
        print(f"\nMISSING skills={result.skills_missing} agents={result.agents_missing}",
              file=sys.stderr)
        return 1
    print(f"\nok: {len(result.skills_loaded)} skills and {len(result.agents_loaded)} agents "
          "loaded from the workspace")
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    """Create the .openhands discovery layout (skills/agents) for OpenHands."""
    from .provision import provision_project

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    result = provision_project(root)
    print(json.dumps(result.to_dict(), indent=2))
    print(f"\nmethod={result.method}: OpenHands will now discover "
          f"{len(list((root / 'skills').glob('*/SKILL.md')))} skills and "
          f"{len(list((root / 'agents').glob('*.md')))} agents from {root}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    finding = Finding.from_dict(json.loads(Path(args.finding).read_text(encoding="utf-8")))
    try:
        out = write_report(finding, args.out, remediation=args.remediation or "",
                           draft=args.draft)
    except PermissionError as exc:
        print(f"report: {exc}", file=sys.stderr)
        return 2
    print(f"report written to {out}")
    print(f"submission_ready={is_submission_ready(finding)}")
    return 0


@_fixture_command
def cmd_engagement(args: argparse.Namespace) -> int:
    from .evidence import EvidenceStore
    from .findings import FindingRepository, document_finding
    from .models import Finding
    from .reference_engagement import run_reference_engagement

    summary = run_reference_engagement(args.workdir)
    print(json.dumps(summary["stages"], indent=2, default=str))
    print(f"\nclassification: {summary['finding']['classification']}")

    # Automatic documentation: the reference engagement is a real, verified run, so
    # its finding is persisted to the findings repository. The engine only
    # classifies CONFIRMED after the independent verifier re-ran the PoC, and the
    # evidence gate re-checks that every referenced artefact still resolves.
    finding = Finding.from_dict(summary["finding"])
    evidence = EvidenceStore(Path(args.workdir) / "evidence")
    repo = FindingRepository(args.findings_dir)
    record = document_finding(
        repo, finding, evidence_exists=lambda eid: evidence.get(eid) is not None
    )
    print(f"documented finding {record.finding_id} as {record.status} "
          f"in {args.findings_dir}")
    return 0


def cmd_fork_targets(args: argparse.Namespace) -> int:
    from .targets import FORK_TARGETS, is_fetched, rpc_url

    payload = [
        {
            "name": t.name,
            "program": t.program,
            "scope_asset": t.scope_asset,
            "upstream": t.upstream,
            "pinned_commit": t.pinned_commit,
            "harness": t.harness,
            "fetched": is_fetched(t),
            "rpc": rpc_url(t),
        }
        for t in FORK_TARGETS
    ]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for t in payload:
        print(f"  {t['name']:22} {t['program']:20} fetched={t['fetched']} {t['scope_asset']}")
    print(f"\n{len(payload)} real-target fork harnesses")
    return 0


def cmd_fork_fetch(args: argparse.Namespace) -> int:
    from .targets import fetch, get_fork_target, is_fetched

    target = get_fork_target(args.target)
    rc, out = fetch(target)
    print(out[-3000:])
    print(f"fetched={is_fetched(target)} rc={rc}")
    return 0 if rc == 0 and is_fetched(target) else 1


def cmd_fork_run(args: argparse.Namespace) -> int:
    from .fork import run_fork_campaign
    from .targets import get_fork_target

    target = get_fork_target(args.target)
    summary = run_fork_campaign(
        target, args.workdir, runs=args.runs, depth=args.depth, timeout=args.timeout
    )
    print(json.dumps(
        {k: v for k, v in summary.items() if k not in ("stages",)}, indent=2, default=str
    ))
    for stage, res in summary.get("stages", {}).items():
        if isinstance(res, dict) and "passed" in res:
            print(f"  [{stage}] passed={res['passed']} failed={res['failed']} "
                  f"skipped={res['skipped']}")
    print(f"\nstatus: {summary.get('status')}")
    return 0 if summary.get("status") == "COMPLETED" else 2


def cmd_fork_verify(args: argparse.Namespace) -> int:
    """Independent verification of the documented CV trust boundary (H5)."""
    from .fork import build_trust_boundary_finding
    from .targets import get_fork_target, runner

    target = get_fork_target(args.target)
    finding = build_trust_boundary_finding(target)

    # Independent reproduction: re-run the H5 PoC itself in a fresh process. The
    # verifier only treats `reproduce` as satisfied if the PoC actually passes.
    def reproduce() -> bool:
        res = runner(target).test(
            target.test_contracts.get("adversarial"),
            verbosity=2,
            extra_args=["--match-test", "test_H5_cv_rebalance_is_unbounded_by_the_wrapper"],
        )
        return res.returncode == 0 and res.passed >= 1 and res.failed == 0

    ctx = VerificationContext(
        in_scope=True,
        scope_reference=target.scope_asset,
        protection_exists=False,
        behavior_intentional=False,
        duplicate_known=False,
        # Attacker control is UNPROVEN, not disproven: no CV-side path that
        # over-states collateral has been found, but none has been ruled out.
        attacker_controls_input=None,
        reachable=None,                  # not established
        measurable_impact=None,          # impact not demonstrated
        reproduce=reproduce,
    )
    result = IndependentVerifier().verify(finding, ctx)
    print(json.dumps(result.to_dict(), indent=2))
    print(f"\nclassification: {finding.classification.value}")
    return 0


def cmd_fork_ledger(args: argparse.Namespace) -> int:
    from .ledger import EngagementLedger
    from .targets import get_fork_target

    target = get_fork_target(args.target)
    ledger = EngagementLedger(args.ledger_dir, target.name)
    view = ledger.view()
    for hid, rec in view.items():
        print(f"  [{rec['status']:20}] {hid}")
        print(f"       {rec['title']}")
    print(f"\n{len(view)} hypotheses; disproven={len(ledger.disproven_hypotheses())}; "
          f"open={len(ledger.open_hypotheses())}")
    if args.out:
        Path(args.out).write_text(json.dumps(view, indent=2, default=str), encoding="utf-8")
    return 0


def cmd_gha_analyze(args: argparse.Namespace) -> int:
    """Detect the reachable workflow_run artifact-checkout vulnerability class."""
    from .gha import analyze_file, analyze_tree, render, to_json

    root = Path(args.path)
    if not root.exists():
        print(f"path not found: {root}", file=sys.stderr)
        return 2
    try:
        cands = analyze_file(root) if root.is_file() else analyze_tree(root)
    except RuntimeError as exc:  # PyYAML missing
        print(f"UNSUPPORTED: {exc}", file=sys.stderr)
        return 3
    if args.json:
        print(to_json(cands))
    else:
        print(render(cands))
    return 1 if cands else 0


def cmd_gha_bench(args: argparse.Namespace) -> int:
    """Run the GitHub Actions analyzer benchmark."""
    from .gha_bench import main as bench_main

    argv = []
    if args.corpus:
        argv += ["--corpus", args.corpus]
    if args.json:
        argv += ["--json"]
    return bench_main(argv)


def cmd_agents(args: argparse.Namespace) -> int:
    root = Path(__file__).resolve().parent.parent
    agents_dir = root / "agents"
    skills_dir = root / "skills"
    agents = sorted(p.stem for p in agents_dir.glob("*.md")) if agents_dir.is_dir() else []
    skills = sorted(p.parent.name for p in skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []
    print(json.dumps({"agents": agents, "skills": skills}, indent=2))
    return 0


def _project_root_for(path: Path) -> Path:
    for parent in [path.parent, *path.parents]:
        if (parent / "foundry.toml").is_file() or (parent / ".git").exists():
            return parent
    return path.parent


def _ingest_with_imports(entry: str | Path) -> object:
    """Ingest a single file together with its internal import closure.

    A directory is the target as a whole; a file is an entry point, so its
    imports are part of the same protocol. Unrelated same-named contracts
    outside the closure are excluded, which is what lets a multi-file protocol
    compose without a name collision.
    """
    from .ingest import ingest

    path = Path(entry)
    if not path.is_file():
        return ingest(entry), ()
    root = _project_root_for(path.resolve())
    files: dict[str, str] = {}
    skipped = ("/.git/", "/out/", "/cache/", "/lib/", "/node_modules/")
    for candidate in root.rglob("*.sol"):
        if len(files) >= 2000:
            break
        posix = candidate.as_posix()
        if any(part in posix for part in skipped):
            continue
        try:
            files[candidate.relative_to(root).as_posix()] = candidate.read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            continue
    entry_rel = path.resolve().relative_to(root).as_posix()
    from .ingest.solc import discover_compile_inputs, import_closure_with_dependencies

    include, remaps, _ = discover_compile_inputs(root)
    closure, unresolved, loaded = import_closure_with_dependencies(
        files, [entry_rel], remaps, root, include)
    if not closure:
        return ingest(entry), tuple(unresolved)
    from .ingest.solidity import SurfaceReport, scan_source

    contracts = []
    for rel in closure:
        src = loaded.get(rel)
        if src is None:
            continue
        try:
            contracts.extend(scan_source(src, rel))
        except Exception:  # noqa: BLE001 -- unreadable is not complete
            continue
    errors = tuple(f"unresolved import: {spec}" for spec in unresolved)
    return (SurfaceReport(root=str(root), files=tuple(closure),
                          contracts=tuple(contracts), errors=errors),
            tuple(unresolved))


def _ingest_vyper(entry: str | Path) -> tuple[object, tuple, tuple]:
    """Ingest a Vyper module (or a tree of them) as contract surfaces."""
    from .ingest.solidity import SurfaceReport
    from .ingest.vyper import evaluate_vyper, scan_vyper
    from .ingest.vyper_synth import vyper_to_surface

    path = Path(entry)
    paths = sorted(path.rglob("*.vy")) if path.is_dir() else [path]
    contracts = []
    leads = []
    errors: list[str] = []
    files: list[str] = []
    for candidate in paths:
        try:
            source = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{candidate}: {exc}")
            continue
        files.append(str(candidate))
        contracts.append(vyper_to_surface(source, name=candidate.stem,
                                          path=str(candidate)))
        leads.extend(evaluate_vyper(scan_vyper(source, str(candidate))))
    return (SurfaceReport(root=str(path), files=tuple(files),
                          contracts=tuple(contracts), errors=tuple(errors)),
            (), tuple(leads))


def cmd_completeness(args: argparse.Namespace) -> int:
    """Which ways this target can still be missed, and whether a negative holds.

    Runs the real stack a run would use: language coverage, synthesis model
    coverage, the scan leads and (with ``--search``) the bounded-exhaustive
    certifier. Builds the universal completeness report and exits 2 while any
    dimension is open, so a "clean" answer cannot be produced for a target that
    was not fully seen.
    """
    from .completeness import LeadLedger, applicable_categories, assess
    from .ingest import assess_coverage, detect_language, evaluate

    if not os.path.exists(args.path):
        print(f"completeness: path not found: {args.path}", file=sys.stderr)
        return 2
    language = getattr(args, "language", "auto")
    if language == "auto":
        language = detect_language(args.path)
    coverage = assess_coverage(
        args.path, language,
        allow_unscanned=tuple(getattr(args, "allow_unscanned", []) or ()),
    )
    execution_payload = None
    if getattr(args, "exec_record", None):
        from pathlib import Path

        try:
            execution_payload = json.loads(
                Path(args.exec_record).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            execution_payload = {
                "executed_on_chain": False,
                "engine": f"unreadable-record ({type(exc).__name__})",
            }

    try:
        from .intake.scan import intake as run_intake

        intake_payload = run_intake(
            args.path,
            allow_unscanned=tuple(getattr(args, "allow_unscanned", []) or ()),
        ).to_dict()
    except Exception:  # noqa: BLE001 -- a failed intake is an open gate, never clean
        intake_payload = {
            "status": "INCOMPLETE",
            "gaps": [{"path": str(args.path), "kind": "intake-error"}],
        }

    model_payload = None
    leads_report = None
    applicable = None
    exercised = None
    branch_payload = None
    guard_payload = None
    search_payload = None
    composition_payload = None
    symbolic_payload = None
    if language in ("solidity", "vyper"):
        from .ingest.synthesize import synthesize

        vyper_leads: tuple | None = None
        if language == "vyper":
            surface, unresolved_imports, vyper_leads = _ingest_vyper(args.path)
        else:
            surface, unresolved_imports = _ingest_with_imports(args.path)
        available = True
        gaps: list = []
        signals: list[str] = []
        exercised_signals: list[str] = []
        searchable: list[tuple[str, object, list, list[str]]] = []
        searchable_contracts = 0
        contracts_with_branches = 0
        contracts_with_guards = 0
        for contract in surface.contracts:
            signals.append(contract.name)
            signals.extend(contract.state_vars)
            signals.extend(func.name for func in contract.functions)
            try:
                target, synth = synthesize(contract)
            except Exception:  # noqa: BLE001 -- unreadable is not complete
                available = False
                continue
            exercised_signals.extend(synth.modelled_ops)
            if synth.modelled_ops:
                searchable_contracts += 1
                _paths = list(synth.model_coverage.get("paths") or ())
                searchable.append((contract.name, target, _paths,
                                   list(synth.modelled_ops)))
                if any(int(p.get("branches", 0)) > 0 for p in _paths):
                    contracts_with_branches += 1
                if any(int(p.get("guards", 0)) > 0 for p in _paths):
                    contracts_with_guards += 1
            ledger = synth.model_coverage or {}
            if not ledger.get("available", True):
                available = False
            gaps.extend(ledger.get("gaps") or ())
        unresolved_gaps = []
        for item in unresolved_imports:
            if isinstance(item, dict):
                spec = item.get("spec", "")
                path = item.get("path") or str(args.path)
                line = item.get("line", 0)
            else:
                spec, path, line = str(item), str(args.path), 0
            unresolved_gaps.append({
                "kind": "unresolved-import",
                "path": path,
                "line": line,
                "statement": f"import {spec}",
            })
        gaps.extend(unresolved_gaps)
        model_payload = {"available": available, "gaps": gaps}
        applicable = applicable_categories(signals)
        exercised = applicable_categories(exercised_signals)

        if vyper_leads is not None:
            leads_report = {"leads": vyper_leads, "suppressed": ()}
        else:
            suppressed: tuple = ()
            try:
                from .scan.engine import scan_tree

                suppressed = tuple(scan_tree(args.path).suppressed)
            except Exception:  # noqa: BLE001 -- a scan miss is not a clean scan
                suppressed = ()
            leads_report = {"leads": evaluate(surface), "suppressed": suppressed}

        if getattr(args, "search", False) and searchable:
            from .assurance.certify import CertifyConfig, certify

            depth = int(getattr(args, "depth", 2) or 2)
            no_dedup = getattr(args, "no_state_dedup", False)

            def _sides(hits: object) -> dict:
                return {op: {str(index): sorted(sides)
                             for index, sides in effect_sides.items()}
                        for op, effect_sides in (hits or {}).items()}

            certs: list[dict] = []
            branch_contracts: list[dict] = []
            guard_contracts: list[dict] = []
            for name, target, paths, ops in searchable:
                if no_dedup:
                    target.disable_state_exploration()
                target.branch_hits = {}
                target.guard_hits = {}
                cert = certify(target, CertifyConfig(max_depth=depth))
                certs.append(cert.to_dict())
                branch_contracts.append({
                    "contract": name,
                    "branches": {f"{name}.{p.get('function', '')}":
                                 int(p.get("branches", 0)) for p in paths},
                    "hits": {f"{name}.{op}": sides
                             for op, sides in _sides(target.branch_hits).items()},
                    "exercised_ops": [f"{name}.{op}" for op in ops],
                    "bound": cert.complete_to_depth,
                })
                guard_contracts.append({
                    "contract": name,
                    "guards": {f"{name}.{p.get('function', '')}":
                               int(p.get("guards", 0)) for p in paths},
                    "hits": {f"{name}.{op}": sides
                             for op, sides in _sides(target.guard_hits).items()},
                    "exercised_ops": [f"{name}.{op}" for op in ops],
                })

            search_payload = {
                "contracts": certs,
                "contracts_total": len(searchable),
                "contracts_searched": len(searchable),
            }
            branch_payload = {
                "contracts": branch_contracts,
                "contracts_total": contracts_with_branches,
                "contracts_searched": contracts_with_branches,
            }
            guard_payload = {
                "contracts": guard_contracts,
                "contracts_total": contracts_with_guards,
                "contracts_searched": contracts_with_guards,
            }

            deepen = int(getattr(args, "deepen", 0) or 0)
            from .completeness import branch_dimension

            if deepen > 0:
                for (name, target, _paths, _ops), bp in zip(searchable,
                                                           branch_contracts):
                    if branch_dimension(bp).status != "OPEN":
                        continue
                    target.branch_hits = {}
                    escalated = certify(
                        target, CertifyConfig(max_depth=depth + deepen))
                    bp["escalated"] = {
                        "bound": escalated.complete_to_depth,
                        "hits": {f"{name}.{op}": sides
                                 for op, sides in _sides(
                                     target.branch_hits).items()},
                    }
                    if escalated.violations:
                        print(
                            f"NOTE: the deeper run on {name} broke "
                            f"{len(escalated.violations)} invariant(s) the base "
                            "run did not; treat as a lead, not a finding.",
                            file=sys.stderr)

            contracts_list = list(surface.contracts)
            by_name: dict[str, list[str]] = {}
            for c in contracts_list:
                by_name.setdefault(c.name, []).append(c.path)
            duplicates = {n: sorted(set(p)) for n, p in by_name.items()
                          if len(p) > 1}
            contracts_map = {c.name: c for c in contracts_list}
            inheritance = [
                {"contract": c.name, "base": base}
                for c in contracts_list for base in dict.fromkeys(c.bases)
            ]
            unresolved_bases = [i for i in inheritance
                                if i["base"] not in contracts_map]
            if duplicates:
                composition_payload = {
                    "edges": [],
                    "unresolved": [],
                    "inheritance": inheritance,
                    "unresolved_bases": unresolved_bases,
                    "error": "duplicate contract name(s) across files: "
                             + ", ".join(f"{n} ({', '.join(paths)})"
                                         for n, paths in sorted(duplicates.items())),
                }
            elif len(contracts_map) > 1 or unresolved_bases:
                from .ingest.callgraph import infer_calls

                try:
                    graph = infer_calls(contracts_map)
                    edges = [e.to_dict() for e in graph.edges]
                    unresolved = list(graph.unresolved)
                    if edges or unresolved or inheritance:
                        if len(contracts_map) > 8:
                            composition_payload = {
                                "edges": edges,
                                "unresolved": unresolved,
                                "error": f"{len(contracts_map)} contracts exceed "
                                         "the composition cap (8)",
                            }
                        else:
                            from .ingest.protocol import build_protocol

                            protocol, rep = build_protocol(
                                contracts_map, infer_links=True)
                            pcert = certify(
                                protocol,
                                CertifyConfig(max_depth=depth,
                                              max_sequences=50_000),
                            )
                            composition_payload = {
                                "edges": edges,
                                "unresolved": unresolved,
                                "inheritance": inheritance,
                                "unresolved_bases": unresolved_bases,
                                "coverage": rep.model_coverage,
                                "certificate": pcert.to_dict(),
                            }
                            # The composed protocol is the better model: it
                            # resolves the external edges the per-contract
                            # synthesis leaves as gaps.
                            cov = rep.model_coverage or {}
                            model_payload = {
                                "available": bool(cov.get("available", True)),
                                "gaps": list(cov.get("gaps") or ()) + unresolved_gaps,
                            }
                except Exception as exc:  # noqa: BLE001 -- a failed compose is a gap
                    composition_payload = {
                        "edges": [],
                        "unresolved": [],
                        "error": f"{type(exc).__name__}: {exc}",
                    }

        if getattr(args, "symbolic", False) and searchable:
            symbolic_unsupported: list[str] = []
            for name, target, _paths, _ops in searchable:
                try:
                    from .symbolic.executor import (
                        from_op_models, reachable_operations,
                    )

                    sym_ops, unsupported = from_op_models(target.op_models())
                    symbolic_unsupported.extend(f"{name}: {u}" for u in unsupported)
                    if not sym_ops:
                        continue
                    domains: dict[str, tuple[int, int]] = {}
                    values: dict[str, tuple] = {}
                    for spec in target.ops():
                        for pname, vals in spec.param_domain.items():
                            if vals and all(isinstance(v, int) for v in vals):
                                lo, hi = min(vals), max(vals)
                                if pname in domains:
                                    lo = min(lo, domains[pname][0])
                                    hi = max(hi, domains[pname][1])
                                domains[pname] = (lo, hi)
                            else:
                                values[pname] = tuple(vals)
                    reach = reachable_operations(
                        sym_ops, domains=domains, values=values,
                        max_depth=int(getattr(args, "depth", 2) or 2),
                        max_paths=int(getattr(args, "symbolic_paths", 2000) or 2000),
                    )
                    symbolic_unsupported.extend(
                        f"{name}: {u}" for u in reach.unsupported)
                except Exception as exc:  # noqa: BLE001 -- a symbolic failure is a gap
                    symbolic_unsupported.append(
                        f"{name}: {type(exc).__name__}: {exc}")
            symbolic_payload = {"unsupported": symbolic_unsupported}
    elif language in ("rust", "go", "java", "php", "csharp"):
        from .ingest import (
            evaluate_csharp, evaluate_go, evaluate_java, evaluate_php,
            evaluate_rust, ingest_csharp, ingest_go, ingest_java, ingest_php,
            ingest_rust,
        )

        if language == "rust":
            leads_report = {"leads": evaluate_rust(ingest_rust(args.path)),
                            "suppressed": ()}
        elif language == "java":
            leads_report = {"leads": evaluate_java(ingest_java(args.path)),
                            "suppressed": ()}
        elif language == "csharp":
            leads_report = {"leads": evaluate_csharp(ingest_csharp(args.path)),
                            "suppressed": ()}
        elif language == "php":
            leads_report = {"leads": evaluate_php(ingest_php(args.path)),
                            "suppressed": ()}
        else:
            leads_report = {"leads": evaluate_go(ingest_go(args.path)),
                            "suppressed": ()}

    triage = None
    if getattr(args, "triage", None):
        payload = json.loads(Path(args.triage).read_text(encoding="utf-8"))
        triage = LeadLedger.from_dict(payload)
    elif getattr(args, "require_triage", False):
        triage = LeadLedger()

    report = assess(subject=args.path, language=coverage,
                    intake=intake_payload, model=model_payload,
                    applicable=applicable, exercised=exercised,
                    branch=branch_payload, guard=guard_payload,
                    composition=composition_payload,
                    symbolic=symbolic_payload,
                    execution=execution_payload,
                    leads=leads_report, triage=triage,
                    search=search_payload)
    if getattr(args, "json", False):
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.render_markdown())
    return 2 if report.verdict == "INCOMPLETE" else 0


def cmd_provenance(args: argparse.Namespace) -> int:
    """Where did this tree's dependencies come from? Exit 2 on a named risk."""
    from .provenance import render, scan_tree

    report = scan_tree(args.path)
    if getattr(args, "json", False):
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render(report), end="")
    if report.status == "NO_MANIFEST":
        return 2
    return 2 if report.status == "PROVENANCE_RISK" else 0


def cmd_artifact(args: argparse.Namespace) -> int:
    """Sign and verify a produced artifact with ML-DSA-65. Never a weaker scheme."""
    from .pqc import artifact_sig

    action = getattr(args, "artifact_command", "status")
    if action == "status":
        state = artifact_sig.status()
        print(json.dumps(state, indent=2) if getattr(args, "json", False)
              else f"artifact signing: {state['algorithm'] or 'BLOCKED'}"
              + (f" -- {state['reason']}" if state["reason"] else ""))
        return 0 if state["available"] == "True" else 2

    if action == "keygen":
        try:
            key = artifact_sig.generate_keypair()
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        out = Path(args.out)
        out.write_text(json.dumps({
            "algorithm": key.algorithm,
            "public_key": key.public_key.hex(),
            "secret_key": key.secret_key.hex(),
            "public_key_sha256": key.to_dict()["public_key_sha256"],
        }, indent=2) + "\n")
        out.chmod(0o600)
        print(f"artifact: wrote {key.algorithm} key to {out} (mode 600)")
        return 0

    if action == "sign":
        try:
            raw = json.loads(Path(args.key).read_text())
            key = artifact_sig.KeyPair(bytes.fromhex(raw["public_key"]),
                                       bytes.fromhex(raw["secret_key"]),
                                       raw.get("algorithm", artifact_sig.ALGORITHM))
            _, payload = artifact_sig.sign_file(args.file, key)
        except FileNotFoundError as exc:
            print(f"artifact: {exc}", file=sys.stderr)
            return 2
        except (KeyError, ValueError) as exc:
            print(f"artifact: unusable key: {exc}", file=sys.stderr)
            return 2
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        sidecar = Path(args.out or (args.file + ".sig.json"))
        sidecar.write_text(payload)
        print(f"artifact: signed {args.file} -> {sidecar} (ML-DSA-65)")
        return 0

    if action == "verify":
        ok, reason = artifact_sig.verify_sidecar(args.file, args.signature)
        print(("artifact: " if ok else "artifact: FAIL ") + reason)
        return 0 if ok else 1
    print(f"artifact: unknown action {action!r}", file=sys.stderr)
    return 2


def cmd_semantics(args: argparse.Namespace) -> int:
    """Name the semantics family of an engine, and decide distinctness."""
    from .semantics import describe, distinct_semantics, render

    producer = getattr(args, "producer", None)
    verifier = getattr(args, "verifier", None)
    if producer and verifier:
        verdict = distinct_semantics(producer, verifier)
        payload = {
            "producer": describe(producer),
            "verifier": describe(verifier),
            "distinct_semantics": verdict,
        }
        if getattr(args, "json", False):
            print(json.dumps(payload, indent=2))
        else:
            state = {True: "DISTINCT", False: "SAME SEMANTICS", None: "UNCLASSIFIED"}[verdict]
            print(f"semantics: {state} -- {payload['producer']['engine']} is "
                  f"{payload['producer']['semantics']}, {payload['verifier']['engine']} is "
                  f"{payload['verifier']['semantics']}")
        return 0 if verdict is True else 1
    if getattr(args, "engine", None):
        print(json.dumps(describe(args.engine), indent=2))
        return 0
    print(render())
    return 0


def cmd_spec(args: argparse.Namespace) -> int:
    """Mine the claims a source makes, and audit the derived invariants."""
    from .spec import mine, validate

    action = getattr(args, "spec_command", "mine")
    if action == "audit" and getattr(args, "target", ""):
        # A registered target is audited through its own invariants; no file.
        return _cmd_spec_audit(args)
    if not getattr(args, "source", ""):
        print("spec: --source is required (or --target for an audit)",
              file=sys.stderr)
        return 2
    path = Path(args.source)
    if not path.exists():
        print(f"spec: no such source: {path}", file=sys.stderr)
        return 2
    if action == "audit":
        if path.is_dir():
            print("spec audit: --source must be a file; an audit names one "
                  "function of one contract", file=sys.stderr)
            return 2
        return _cmd_spec_audit(args)
    if path.is_dir():
        return _cmd_spec_tree(path, action, args)
    source = path.read_text(encoding="utf-8", errors="replace")
    if action == "validate":
        result = validate(source, path=str(path),
                          max_depth=int(getattr(args, "depth", 2)))
    else:
        result = mine(source, path=str(path))
    if action == "validate":
        weak = [row for row in result.audit if row.get("status") == "SURVIVED"]
        errors = [row for row in result.audit if row.get("status") == "ERROR"]
    else:
        weak, errors = [], []
    if getattr(args, "json", False):
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"spec: {len(result.claims)} claim(s), "
              f"{len(result.unevaluated)} unevaluated by the mutation set")
        for claim in result.claims:
            print(f"  {claim.kind:14} {claim.contract}.{claim.function}: {claim.text}")
        for row in result.audit:
            print(f"  audit {row.get('status', ''):10} {row.get('name','')} "
                  f"{row.get('invariant','') or row.get('reason','')}")
    if errors:
        return 2
    if weak:
        print(f"spec: {len(weak)} mutation(s) survived; the invariant set is weak "
              "evidence on this target", file=sys.stderr)
    return 0


def _cmd_spec_tree(root: Path, action: str, args: argparse.Namespace) -> int:
    """Mine or validate every source file under a tree, one contract at a time."""
    from .control import load_source_tree
    from .spec import mine, validate

    files = load_source_tree(root, suffixes=(".sol", ".vy"))
    if not files:
        print(f"spec: no Solidity or Vyper source under {root}", file=sys.stderr)
        return 2
    rows: list[dict[str, Any]] = []
    errors = 0
    weak = 0
    for relative, source in files.items():
        if action == "validate":
            result = validate(source, path=relative,
                              max_depth=int(getattr(args, "depth", 2)))
            errors += sum(1 for r in result.audit if r.get("status") == "ERROR")
            weak += sum(1 for r in result.audit if r.get("status") == "SURVIVED")
        else:
            result = mine(source, path=relative)
        rows.append({"file": relative, **result.as_dict()})
    if getattr(args, "json", False):
        print(json.dumps(rows, indent=2))
    else:
        total = sum(len(r["claims"]) for r in rows)
        unevaluated = sum(len(r["unevaluated"]) for r in rows)
        print(f"spec: {total} claim(s) over {len(rows)} file(s), "
              f"{unevaluated} unevaluated by the mutation set")
        for row in rows:
            for claim in row["claims"]:
                print(f"  {row['file']}: {claim['kind']:14} "
                      f"{claim['contract']}.{claim['function']}: {claim['text']}")
    if errors:
        return 2
    if weak:
        print(f"spec: {weak} mutation(s) survived; the invariant set is weak "
              "evidence on this tree", file=sys.stderr)
    return 0


def _cmd_spec_audit(args: argparse.Namespace) -> int:
    """Audit one property statement: is it falsifiable, framed, non-vacuous?"""
    from .mathref import extract_function
    from .spec.statement import (SOUND, audit_math_statement,
                                 audit_target_invariant)

    if getattr(args, "target", ""):
        from .invariants.registry import make_target
        try:
            target = make_target(args.target)
        except KeyError as exc:
            print(f"spec audit: {exc}", file=sys.stderr)
            return 2
        ids = [getattr(inv, "inv_id", "") for inv in target.invariants()]
        if not args.inv:
            print(f"spec audit: {args.target} declares: {', '.join(ids)}",
                  file=sys.stderr)
            return 2
        if args.inv not in ids:
            print(f"spec audit: no invariant {args.inv!r}; known: {', '.join(ids)}",
                  file=sys.stderr)
            return 2
        audit = audit_target_invariant(target, args.inv, max_depth=args.depth)
        print(json.dumps(audit.to_dict(), indent=2) if args.json else audit.line())
        return 0 if audit.verdict == SOUND else 2

    if not args.source or not args.function:
        print("spec audit: needs --source and --function, or --target and --inv",
              file=sys.stderr)
        return 2
    try:
        invariants = tuple(_math_invariant(s) for s in args.invariant)
        sweep = _math_params(args.param)
    except ValueError as exc:
        print(f"spec audit: {exc}", file=sys.stderr)
        return 2
    if not invariants:
        print("spec audit: declare at least one --invariant", file=sys.stderr)
        return 2
    extracted = extract_function(args.source, args.function,
                                 contract=args.contract, params=sweep,
                                 invariants=invariants, wrap=False)
    if not extracted.ok:
        print(f"spec audit: UNMODELLED -- {extracted.reason}", file=sys.stderr)
        for gap in extracted.gaps:
            print(f"  gap: {gap.label()}", file=sys.stderr)
        return 2
    audits = [audit_math_statement(extracted.model, inv) for inv in invariants]
    if args.json:
        print(json.dumps([a.to_dict() for a in audits], indent=2))
    else:
        for audit in audits:
            print(audit.line())
    return 0 if all(a.verdict == SOUND for a in audits) else 2


def cmd_proof(args: argparse.Namespace) -> int:
    """Emit a Lean obligation for one modelled function, and check it if Lean exists."""
    from .mathref.source import extract_function
    from .proof.lean import check_lean, emit_lean

    action = getattr(args, "proof_action", "")
    if action != "lean":
        print("usage: blackheart proof lean", file=sys.stderr)
        return 2
    try:
        invariants = tuple(_math_invariant(s) for s in args.invariant)
        sweep = _math_params(args.param)
    except ValueError as exc:
        print(f"proof lean: {exc}", file=sys.stderr)
        return 2
    extracted = extract_function(args.source, args.function, contract=args.contract,
                                 params=sweep, invariants=invariants, wrap=args.wrap)
    if not extracted.ok:
        print(f"UNMODELLED -- {extracted.reason}")
        for gap in extracted.gaps:
            print(f"  gap: {gap.label()}")
        return 2
    text = emit_lean(extracted.model)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    check = check_lean(text)
    if args.json:
        payload = check.to_dict()
        payload["lean"] = text
        print(json.dumps(payload, indent=2))
    else:
        print(check.line())
        if args.out:
            print(f"  emitted {args.out}")
    return 0 if check.status in ("PROVEN", "OPEN_GOALS", "UNAVAILABLE") else 1


def cmd_repro(args: argparse.Namespace) -> int:
    """Record a reproduction, or re-check one: inputs, environment, commands."""
    import shlex

    from .repro.artifact import (
        MISMATCH, UNAVAILABLE, Artifact, Command, build_artifact, verify,
    )

    action = getattr(args, "repro_action", "")
    if action == "write":
        def argv_of(text: str) -> tuple[str, ...]:
            text = text.strip()
            if text.startswith("["):
                return tuple(str(a) for a in json.loads(text))
            return tuple(shlex.split(text))

        try:
            commands = [Command(argv_of(text), expect=args.expect)
                        for text in args.command]
        except ValueError as exc:
            print(f"repro write: bad --command: {exc}", file=sys.stderr)
            return 2
        if not commands:
            print("repro write: give at least one --command", file=sys.stderr)
            return 2
        try:
            artifact = build_artifact(args.name, args.verdict, commands,
                                      list(args.input))
        except FileNotFoundError as exc:
            print(f"repro write: {exc}", file=sys.stderr)
            return 2
        path = artifact.write(args.out)
        print(f"recorded {path} -- {len(commands)} command(s), "
              f"environment {artifact.to_dict()['environment_hash'][:16]}...")
        return 0
    if action == "verify":
        try:
            artifact = Artifact.read(args.artifact)
        except (OSError, ValueError) as exc:
            print(f"repro verify: cannot read {args.artifact}: {exc}",
                  file=sys.stderr)
            return 2
        check = verify(artifact)
        print(json.dumps(check.to_dict(), indent=2) if args.json else check.line())
        return 0 if check.status != MISMATCH else 1 if check.status == UNAVAILABLE else 2
    print("usage: blackheart repro {write,verify}", file=sys.stderr)
    return 2


def cmd_lift(args: argparse.Namespace) -> int:
    """Lift runtime bytecode to the shared IR and prove the lift before use."""
    from .ir.differential import verify_lift
    from .ir.lift import lift

    code_hex = getattr(args, "code", None)
    if getattr(args, "address", None):
        from .deployed import verify_contract
        from .rpc import resolve_rpc

        rpc = resolve_rpc(getattr(args, "rpc", None))
        if not rpc:
            print("lift: no reachable RPC, so the address cannot be read", file=sys.stderr)
            return 2
        deployed = verify_contract(args.address, rpc)
        if not deployed.code or deployed.code in ("0x", ""):
            print(f"lift: no runtime code at {args.address}", file=sys.stderr)
            return 2
        code_hex = deployed.code
    if not code_hex:
        print("lift: give --code or --address", file=sys.stderr)
        return 2
    raw = code_hex[2:] if code_hex.startswith("0x") else code_hex
    try:
        code = bytes.fromhex(raw)
    except ValueError:
        print("lift: --code is not hex", file=sys.stderr)
        return 2

    program = lift(code)
    report = verify_lift(code, samples=int(getattr(args, "samples", 12)),
                         seed=int(getattr(args, "seed", 7)), program=program)
    payload = report.as_dict()
    payload["program"] = program.as_dict()
    out = getattr(args, "out", None)
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2))
    else:
        print(f"lift: {len(report.functions)} function(s), "
              f"{report.verified} verified, {report.unverified} unverified")
        for f in report.functions:
            state = "VERIFIED" if f.verified else "UNVERIFIED"
            reason = f.unsupported or f.error or f.lift_incomplete
            if not reason and not f.reached_body:
                reason = "shallow: no sample completed a call"
            print(f"  {f.selector:>10} {state:10} samples={f.samples} "
                  f"agreements={f.agreements} {reason}")
        for note in report.notes:
            print(f"  note: {note}")
    return 0


def cmd_scorecard(args: argparse.Namespace) -> int:
    """The rating: weighted arithmetic over measured evidence, never a guess."""
    from .scorecard import collect, record, render_markdown

    rating = collect(
        benchmark=getattr(args, "benchmark", None),
        findings_root=getattr(args, "findings_dir", None),
        lift=getattr(args, "lift", None),
    )
    if getattr(args, "record", False):
        record(rating, getattr(args, "history", "research/private/rating.jsonl"))
    if getattr(args, "json", False):
        print(json.dumps(rating.as_dict(), indent=2))
    else:
        print(render_markdown(rating))
    if rating.disqualified:
        for d in rating.disqualified:
            print(f"scorecard: DISQUALIFIED {d.key}: {d.note}", file=sys.stderr)
        return 2
    return 0


def cmd_capability(args: argparse.Namespace) -> int:
    """Print the honest capability matrix, or its ranking by blocking power."""
    if getattr(args, "rank", False):
        from . import capability_ranking

        if getattr(args, "json", False):
            print(json.dumps(capability_ranking.as_dict(), indent=2))
        else:
            print(capability_ranking.render_markdown())
        return 0

    from .capability import as_dict, render_markdown

    if getattr(args, "json", False):
        print(json.dumps(as_dict(), indent=2))
    else:
        print(render_markdown())
    return 0


def cmd_languages(args: argparse.Namespace) -> int:
    """Print the language registry, optionally filtered to one tier."""
    from . import languages

    if getattr(args, "json", False):
        payload = languages.as_dict()
        if getattr(args, "tier", None):
            payload["languages"] = [
                entry for entry in payload["languages"]
                if entry["tier"] == args.tier]
        print(json.dumps(payload, indent=2))
        return 0
    if getattr(args, "tier", None):
        entries = languages.with_tier(args.tier)
        lines = [f"{args.tier}: {len(entries)} language(s)", ""]
        lines += [f"  {entry.name:22} {entry.limitation}" for entry in entries]
        print("\n".join(lines))
        return 0
    print(languages.render_markdown())
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Run one executable check and report its leads (0 clean, 1 lead, 2 blocked)."""
    import json as _json
    from pathlib import Path as _Path

    from . import checks

    action = getattr(args, "check_action", None) or "list"
    if action == "list":
        for check_id in checks.check_ids():
            spec = checks.get(check_id)
            print(f"{check_id:18s} {spec.title}\n"
                  f"    limit: {spec.limitation}")
        return 0

    def _read_intent() -> dict:
        return _json.loads(_Path(args.intent).read_text())

    if action == "rwys-evm":
        result = checks.get("rwys-evm").runner(args.calldata, _read_intent())
    elif action == "rwys-solana":
        result = checks.get("rwys-solana").runner(args.transaction, _read_intent())
    elif action == "chain-truth":
        result = checks.get("chain-truth").runner(args.endpoint, args.method)
    elif action == "metadata-integrity":
        content = _Path(args.file).read_bytes()
        result = checks.get("metadata-integrity").runner(args.hash, content)
    elif action == "dns-integrity":
        result = checks.get("dns-integrity").runner(args.domain)
    elif action == "solana-txcheck":
        plan = _json.loads(_Path(args.plan).read_text())
        result = checks.get("solana-txcheck").runner(plan)
    elif action == "prompt-boundary":
        result = checks.get("prompt-boundary").runner(_Path(args.file).read_text())
    elif action == "zk-ceremony":
        result = checks.get("zk-ceremony").runner(args.dir)
    else:  # pragma: no cover - argparse constrains the value
        raise SystemExit(f"unknown check: {action}")

    if getattr(args, "json", False):
        print(_json.dumps(result.to_dict(), indent=2))
    else:
        print(f"{result.check_id}: {result.status}")
        for lead in result.leads:
            print(f"  [{lead.severity}] {lead.rule}: {lead.title}")
            for key, value in lead.evidence.items():
                print(f"      {key}: {value}")
        print(f"  limit: {result.limitation}")
    if result.status in (checks.BLOCKED, checks.INCOMPLETE):
        return 2
    return 1 if result.leads else 0


def cmd_taxonomy(args: argparse.Namespace) -> int:
    """Print the bug-class ledger, and refuse an inconsistent one."""
    from . import taxonomy

    if getattr(args, "reconcile", False):
        from .taxonomy.feed import live_report, recorded_report, render as render_feed

        if getattr(args, "url", "") or getattr(args, "offline", False):
            report = live_report(url=getattr(args, "url", "") or "",
                                 offline=getattr(args, "offline", False))
        else:
            report = recorded_report()
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True)
              if getattr(args, "json", False) else render_feed(report))
        if report.unavailable:
            print(f"SOURCE_UNAVAILABLE: {report.source}: {report.unavailable}",
                  file=sys.stderr)
            return 2
        if report.missing:
            print("MISSING_CLASS: the corpus knows "
                  f"{len(report.missing)} class(es) the ledger does not place",
                  file=sys.stderr)
            return 2
        return 0
    if getattr(args, "check", False):
        try:
            taxonomy.validate()
        except RuntimeError as exc:
            print(f"INCONSISTENT: {exc}")
            return 1
        summary = taxonomy.counts()
        print(f"OK — {summary['total']} classes: {summary['MODELLED']} modelled, "
              f"{summary['LEAD']} lead only, {summary['NAMED_GAP']} named gaps, "
              f"{summary['OUT_OF_SCOPE']} out of scope.")
        return 0
    if getattr(args, "out_of_scope", False):
        for bug in taxonomy.out_of_scope():
            print(f"[{bug.section}] {bug.key}: {bug.title}\n"
                  f"    why not: {bug.reason}\n"
                  f"    belongs to: {bug.belongs_to}")
            if bug.note:
                print(f"    note:    {bug.note}")
        return 0
    if getattr(args, "gaps", False):
        for bug in taxonomy.gaps():
            print(f"[{bug.section}] {bug.key}: {bug.title}\n"
                  f"    why not: {bug.reason}\n"
                  f"    next:    {bug.next_action}")
        return 0
    if getattr(args, "json", False):
        payload = taxonomy.as_dict()
        if getattr(args, "section", None):
            payload["classes"] = [c for c in payload["classes"]
                                  if c["section"] == args.section]
        if getattr(args, "status", None):
            payload["classes"] = [c for c in payload["classes"]
                                  if c["status"] == args.status]
        print(json.dumps(payload, indent=2))
        return 0
    print(taxonomy.render_markdown(section=getattr(args, "section", None),
                                   status=getattr(args, "status", None)))
    return 0


def cmd_limits(args: argparse.Namespace) -> int:
    """Print every way the engine can miss a bug, and gate the taxonomy."""
    from .limits import as_dict, inconsistencies, render_markdown

    if getattr(args, "check", False):
        problems = inconsistencies()
        if problems:
            for problem in problems:
                print(f"INCONSISTENT: {problem}")
            return 1
        print("OK — blind-spot taxonomy is consistent and complete.")
        return 0
    if getattr(args, "json", False):
        print(json.dumps(as_dict(), indent=2))
    else:
        print(render_markdown())
    return 0


def cmd_restrictions(args: argparse.Namespace) -> int:
    """The operating restrictions, each bound to the mechanism that enforces it."""
    from . import mandate

    if getattr(args, "check", False):
        problems = mandate.check()
        for problem in problems:
            print(f"BROKEN: {problem}")
        if problems:
            return 1
        print(f"OK - {len(mandate.RESTRICTIONS)} restrictions, "
              "every enforcement point on disk.")
        return 0
    if getattr(args, "write", None):
        target = Path(args.write)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(mandate.render_markdown(), encoding="utf-8")
        print(f"wrote {target}")
        return 0
    if getattr(args, "json", False):
        print(json.dumps(mandate.as_dict(), indent=2))
    else:
        print(mandate.render_markdown())
    return 0


def _render_symbolic_reachability(items: list[dict]) -> str:
    lines = ["## Symbolic reachability", ""]
    for item in items:
        lines.append(f"### {item['contract']}")
        reachable = item.get("reachable") or {}
        if reachable:
            for name, info in reachable.items():
                lines.append(f"- `{name}` by {info['actor']}: "
                             + " -> ".join(info["sequence"]))
        else:
            lines.append("- no operation reached within the bound")
        notes = (list(item.get("conversion_unsupported") or [])
                 + list(item.get("unsupported") or []))
        for note in notes:
            lines.append(f"- not modelled: {note}")
        if not item.get("exhausted", True):
            lines.append("- the path budget was exhausted; this is not a clean result")
        lines.append("")
    return "\n".join(lines)


def cmd_dataflow(args: argparse.Namespace) -> int:
    """Run SSA-lite whole-program taint/dataflow over local Solidity source."""
    from .dataflow import analyse_source
    from .pipeline import _read_source_files

    files = _read_source_files(args.path)
    if not files:
        print(f"no Solidity source found at {args.path!r}", file=sys.stderr)
        return 2
    result = analyse_source(files, contract_name=args.contract)
    payload = result.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"dataflow contracts={len(result.contracts)} functions={result.functions} "
          f"ssa_nodes={result.ssa_nodes} flows={len(result.flows)} "
          f"unprivileged={len(result.unprivileged)}")
    for flow in result.flows[:args.limit]:
        mark = "UNPRIVILEGED" if flow.unprivileged else "guarded"
        print(f"  [{mark}] {flow.contract}.{flow.function}:{flow.line} "
              f"{flow.source} -> {flow.sink} ({flow.sink_kind})")
        if flow.guard:
            print(f"      guard: {flow.guard}")
    if result.unsupported:
        print(f"  unsupported statements: {len(result.unsupported)} "
              f"(first: {result.unsupported[0][:100]})")
    return 0


def cmd_external(args: argparse.Namespace) -> int:
    """List, doctor or run a registered external tool -- fail-closed, leads only.

    A run needs a compatibility record bound to the target; a missing tool is
    reported missing; parsed output is a list of leads, never a finding.
    """
    from .engines.external import EXTERNAL_TOOLS, doctor, run_external
    from .toolchain.enforce import load_record

    if args.list or not (args.run or args.doctor):
        rows = [tool.to_dict() for tool in EXTERNAL_TOOLS.values()]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                tag = "runnable" if row["runnable"] else "manual"
                print(f"{row['name']:<14} {row['kind']:<9} {tag:<8} "
                      f"{row['license']:<14} {row['gap']}")
        return 0
    if args.doctor:
        rows = doctor()
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                print(f"{row['name']:<14} {row['state']:<9} {row['gap']}")
        return 0 if all(row["state"] != "missing" for row in rows) else 1
    if not args.target:
        print("external --run needs --target", file=sys.stderr)
        return 2
    if not getattr(args, "compatibility", None):
        print(
            "external --run needs --compatibility RECORD: a tool run is an engine "
            "execution and must declare the stack it was verified against "
            "(docs/SECURITY_TOOL_COMPATIBILITY.md, section E)",
            file=sys.stderr,
        )
        return 2
    try:
        record = load_record(args.compatibility)
    except (OSError, ValueError, TypeError) as exc:
        print(f"could not load compatibility record: {exc}", file=sys.stderr)
        return 2
    spec = EXTERNAL_TOOLS.get(args.run)
    outcome = run_external(
        args.run, args.target, compatibility=record,
        repository=args.repository or getattr(record, "repository", "") or "",
        commit=args.commit or getattr(record, "commit", "") or "",
        timeout=args.timeout,
        cwd=args.target if spec is not None and spec.cwd == "target" else ".",
    )
    promotion = None
    if getattr(args, "to_hypotheses", False):
        from .hypothesis.from_leads import leads_to_hypotheses
        promotion = leads_to_hypotheses(outcome, component=args.component)
    target_objs = None
    if getattr(args, "to_target", False) and promotion is not None:
        from .hypothesis.to_target import targets_from_hypotheses
        target_objs = targets_from_hypotheses(
            promotion.promoted, root=args.target,
            certify_result=getattr(args, "certify", False),
            max_depth=getattr(args, "depth", 4))
    pocs = None
    if getattr(args, "poc", False) and target_objs is not None:
        from .hypothesis.to_target import poc_for_target
        pocs = [{"component": t.component, **poc_for_target(
                    t, root=args.target, compatibility=record,
                    repository=args.repository or getattr(record, "repository", "") or "",
                    commit=args.commit or getattr(record, "commit", "") or "",
                    timeout=getattr(args, "poc_timeout", 600))}
                for t in target_objs]
    findings = None
    if getattr(args, "record_finding", False) and pocs is not None:
        from .hypothesis.to_finding import record_reproduction
        from .models import ReviewIndependence
        independence = (ReviewIndependence.INDEPENDENT_MODEL.value
                        if getattr(args, "independent", False)
                        else ReviewIndependence.SAME_MODEL.value)
        findings = [record_reproduction(
                        t, poc, target=args.target,
                        findings_root=args.findings_dir,
                        evidence_root=args.evidence_dir,
                        reviewer=getattr(args, "reviewer", "") or "",
                        review_independence=independence,
                        verification_result=getattr(args, "verification_result", "") or "",
                    ).as_dict()
                    for t, poc in zip(target_objs, pocs)]
    targets = [t.as_dict() for t in target_objs] if target_objs is not None else None
    if args.json:
        data = outcome.as_dict()
        if promotion is not None:
            data["hypotheses"] = promotion.as_dict()
        if targets is not None:
            data["targets"] = targets
        if pocs is not None:
            data["pocs"] = pocs
        if findings is not None:
            data["findings"] = findings
        print(json.dumps(data, indent=2))
    else:
        print(f"{outcome.tool}: {outcome.status} — {outcome.detail}")
        for lead in outcome.leads[:20]:
            print(f"  - {lead}")
        if promotion is not None:
            print(f"hypotheses: {promotion.promoted_count} promoted, "
                  f"{promotion.rejected_count} refused (leads, not findings)")
            for hyp in promotion.promoted:
                print(f"  + {hyp['hyp_id']} [{hyp['category']}] "
                      f"{hyp['attacker_outcome']}")
            for rej in promotion.rejected:
                print(f"  - refused: {rej['reason']}")
        for tgt in (targets or []):
            print(f"  target {tgt['component']}: {tgt['status']} — {tgt['detail']}")
        for poc in (pocs or []):
            print(f"  poc {poc['component']}: {poc.get('status')} — "
                  f"{poc.get('detail', '')}")
        for fnd in (findings or []):
            print(f"  finding {fnd['finding_id']}: {fnd['verdict']} — {fnd['detail']}")
    return 0 if outcome.status in ("COMPLETED", "MANUAL") else 2



def cmd_arsenal(args: argparse.Namespace) -> int:
    """Plan or run the language scanners over a source tree -- leads only.

    A run needs a compatibility record bound to the target; a missing tool is
    reported missing; parsed output is a list of leads, never a finding.
    """
    from .arsenal import plan, render_json, render_markdown, run_plan
    from .toolchain.enforce import load_record

    target = plan(args.target)
    if args.action == "plan":
        if args.json:
            print(json.dumps(render_json(target, []), indent=2))
        else:
            print(render_markdown(target, []))
        return 0
    if not args.compatibility:
        print(
            "arsenal run needs --compatibility RECORD: a scanner run is an engine "
            "execution and must declare the stack it was verified against "
            "(docs/SECURITY_TOOL_COMPATIBILITY.md, section E)",
            file=sys.stderr,
        )
        return 2
    try:
        record = load_record(args.compatibility)
    except (OSError, ValueError, TypeError) as exc:
        print(f"could not load compatibility record: {exc}", file=sys.stderr)
        return 2
    outcomes = run_plan(
        target, compatibility=record,
        repository=args.repository or getattr(record, "repository", "") or "",
        commit=args.commit or getattr(record, "commit", "") or "",
        timeout=args.timeout,
    )
    outdir = Path(args.out or (Path(args.target) / ".blackheart-arsenal"))
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "arsenal.json").write_text(
        json.dumps(render_json(target, outcomes), indent=2), encoding="utf-8")
    markdown = render_markdown(target, outcomes)
    (outdir / "arsenal.md").write_text(markdown, encoding="utf-8")
    print(markdown)
    return 0 if all(o.status not in ("BLOCKED", "INCOMPLETE", "NOT_INSTALLED")
                    for o in outcomes) else 1

def cmd_mcp(args: argparse.Namespace) -> int:
    """Read-only MCP study, one explicit tool probe, or the local fixture suite."""
    if getattr(args, "mcp_command", "study") == "fixture":
        from .mcp.live_fixture import demonstrate

        result = demonstrate()
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            for side in ("vulnerable", "guarded"):
                run = result[side]
                print(f"{side} fixture ({run['url']}): "
                      f"{len(run['classes_found'])} class(es) crossed")
                for finding in run["findings"]:
                    print(f"  {finding['class_id']}: {finding['detail']}")
            print("note: a local server, driven over real HTTP. It proves the flow "
                  "detects the shape; it is not evidence about a third-party "
                  "deployment -- that needs `blackheart mcp study`.")
        return 0 if result["ok"] else 1

    if getattr(args, "mcp_command", "study") == "probe":
        from .mcp.probe import probe
        from .mcp.study import McpAuthorization

        try:
            authorization = McpAuthorization.load(args.authorization)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"mcp probe: {exc}", file=sys.stderr)
            return 2
        token = os.environ.get(args.token_env, "")
        arguments = {}
        for item in args.arg or []:
            if "=" not in item:
                print(f"mcp probe: --arg must be key=value, got {item!r}",
                      file=sys.stderr)
                return 2
            key, value = item.split("=", 1)
            arguments[key] = value
        result = probe(
            args.url, authorization, token=token, tool=args.tool,
            arguments=arguments, allow_tool_call=args.allow_tool_call,
            timeout=args.timeout,
        )
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(f"MCP probe: {result.url} tool={result.tool}")
            print(f"status: {result.status}")
            for reason in result.reasons:
                print(f"- {reason}")
            print("note: one read-only tools/call; a PASS is an observation, "
                  "not a finding")
        return 0 if result.status == "PASS" else (
            2 if result.status == "BLOCKED" else 1)

    from .mcp.study import McpAuthorization, study

    try:
        authorization = McpAuthorization.load(args.authorization)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"mcp study: {exc}", file=sys.stderr)
        return 2
    result = study(args.url, authorization, timeout=args.timeout)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"MCP study: {result.url}")
        print(f"status: {result.status}")
        if result.metadata:
            print(f"protected-resource metadata: {result.metadata.get('resource', '(read)')}")
        if result.authorization_server:
            print(f"authorization server: {result.authorization_server.get('issuer', '(read)')}")
        if result.cors:
            print(f"cors: allow_origin={result.cors.get('allow_origin', '')!r} "
                  f"credentials={result.cors.get('allow_credentials')} "
                  f"reflected={result.cors.get('reflected')}")
        for tool in result.tools:
            name = tool.get("name", "")
            read_only = (tool.get("annotations") or {}).get("readOnlyHint")
            print(f"tool: {name} read_only={read_only}")
        for reason in result.reasons:
            print(f"- {reason}")
        print("note: read-only study; no tool was called and a reflected Origin is a lead, "
              "not a finding")
    return 0 if result.status == "PASS" else (2 if result.status == "BLOCKED" else 1)


def cmd_reachability(args: argparse.Namespace) -> int:
    """Triage a tree's flagged code by remote reachability (the universal vocabulary)."""
    from collections import Counter
    from .reachability import REACHABILITY_RANK, triage_tree
    try:
        language, rows = triage_tree(args.target, language=args.language or None)
    except ValueError as exc:
        print(f"reachability: {exc}", file=sys.stderr)
        return 2
    summary = dict(sorted(
        Counter(r["reachability"] or "UNKNOWN" for r in rows).items(),
        key=lambda kv: REACHABILITY_RANK.get(kv[0], 1),
    ))
    if args.json:
        print(json.dumps({"target": args.target, "language": language,
                          "summary": summary, "rows": rows}, indent=2))
        return 0
    print(f"reachability triage — {language}: {len(rows)} item(s) from {args.target}")
    if summary:
        print("  " + ", ".join(f"{k}={v}" for k, v in summary.items()))
    ordered = sorted(rows, key=lambda r: (
        REACHABILITY_RANK.get(r["reachability"] or "UNKNOWN", 1), r["path"], r["line"]))
    for r in ordered:
        tag = r["reachability"] or "UNKNOWN"
        suffix = f"  [{r['rule']}]" if r["rule"] else ""
        print(f"  {tag:<12} {r['path']}:{r['line']}  {r['function']}{suffix}")
    return 0


def cmd_code_query(args: argparse.Namespace) -> int:
    """Typed semantic queries over a tree's own model (no new parse)."""
    from .ingest.semantic import build

    index = build(args.source, limit=args.limit)
    payload: dict = {"summary": index.summary()}
    if args.query:
        try:
            payload["answer"] = index.query(args.query, args.name or "")
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        payload["query"] = {"kind": args.query, "name": args.name or ""}
    else:
        payload["operations"] = [op.to_dict() for op in index.operations]
        payload["state_types"] = {c: index.types_of(c) for c in index.contracts}
    if args.json:
        print(json.dumps(payload, indent=2, default=str))
        return 0
    summary = payload["summary"]
    print(f"semantic index {summary['root']}: {summary['files']} file(s), "
          f"{summary['contracts']} contract(s), {summary['modelled']}/"
          f"{summary['operations']} operations modelled")
    for row in summary["unreadable"]:
        print(f"  unreadable: {row}")
    answer = payload.get("answer")
    if answer is None:
        for op in payload["operations"]:
            mark = "m" if op["modelled"] else " "
            print(f"  [{mark}] {op['contract']}.{op['function']:24} {op['file']}:{op['line']}")
        for contract, types in sorted(payload["state_types"].items()):
            for name, type_ in sorted(types.items()):
                print(f"  {contract}.{name:24} {type_}")
        return 0
    if isinstance(answer, dict):
        for name, type_ in sorted(answer.items()):
            print(f"  {name:24} {type_}")
        return 0
    for row in answer:
        where = f"{row['file']}:{row['line']}" if row["file"] else "-"
        print(f"  {row['value']:44} {where:24} [{row['basis']}] {row['detail']}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan any source tree with the in-engine rule packs -- leads only.

    The coverage ledger is fail-closed: a production language with no rule pack
    is BLOCKED (exit 2), never "clean". `--allow-unscanned` records an explicit
    partial exception. A lead is never a finding.
    """
    from .scan import scan_tree

    if not os.path.exists(args.target):
        print(f"scan: {args.target} does not exist", file=sys.stderr)
        return 2
    report = scan_tree(
        args.target,
        languages=args.language or None,
        allow_unscanned=args.allow_unscanned or (),
        checkpoint=args.checkpoint,
        resume=args.resume,
    )
    if not report.scanned_languages and not report.coverage:
        # Nothing was opened: an empty tree is not a clean tree.
        print("scan: nothing to scan -- no source file for a rule pack "
              "(this is not a clean result)", file=sys.stderr)
        return 2
    fail_level = getattr(args, "fail_on_severity", None)
    severity_rank = {level: i for i, level in enumerate(
        ("info", "low", "medium", "high", "critical"))}
    severity_fail = bool(fail_level) and any(
        severity_rank.get(flag.severity_hint, -1) >= severity_rank[fail_level]
        for flag in report.flags)
    if args.sarif:
        from .scan.sarif import to_sarif

        payload = json.dumps(to_sarif(report), indent=2)
        if args.sarif == "-":
            if args.json:
                print("scan: --sarif - and --json both write their answer to "
                      "stdout; choose one", file=sys.stderr)
                return 2
            print(payload)
        else:
            from pathlib import Path

            Path(args.sarif).write_text(payload + "\n", encoding="utf-8")
            # The note is for a human watching the run; stdout is the machine
            # stream when --json is set, so it must stay parseable.
            print(f"wrote {args.sarif} ({len(report.flags)} lead(s))",
                  file=sys.stderr)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        if report.blocked:
            return 2
        if (args.fail_on_lead and report.flags) or severity_fail:
            return 1
        return 0
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.render_markdown(), end="")
        if report.checkpoint:
            print(f"\ncheckpoint: {report.checkpoint} "
                  f"({report.reused_files} unchanged file(s) reused)")
    if report.blocked:
        return 2
    if (args.fail_on_lead and report.flags) or severity_fail:
        return 1
    return 0


def cmd_fork_harness(args: argparse.Namespace) -> int:
    """Generate a Foundry fork harness from a deployed ABI."""
    from .engines.fork_harness import generate_fork_harness

    try:
        payload = json.loads(Path(args.abi).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read ABI: {exc}", file=sys.stderr)
        return 2
    abi = payload.get("abi") if isinstance(payload, dict) else payload
    try:
        harness = generate_fork_harness(
            abi, address=args.address, chain_id=args.chain_id,
            contract=args.contract, rpc_env=args.rpc_env)
    except (TypeError, ValueError) as exc:
        print(f"harness generation failed: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(harness.solidity, encoding="utf-8")
    print(json.dumps(harness.to_dict(), indent=2))
    return 0


def _fork_spec_blocker(selected, spec, authorization_path: str,
                       asset: str) -> str:
    """The authorization blocker for an external fork spec, or "".

    The built-in corpus is the repository's own fixture replay. A spec is
    external data and may name a third-party target, so it must carry an
    authorization record and pass the same gate every active path uses -- before
    an RPC is resolved. An absent record fails closed.
    """
    if not spec:
        return ""
    if not authorization_path:
        return ("BLOCKED: an external fork spec requires --authorization FILE (and "
                "--asset ASSET); a local replay of the repository's own corpus does not.")
    try:
        authz = _load_authz(authorization_path)
    except (OSError, ValueError) as exc:
        return f"BLOCKED: authorization record unreadable: {exc}"
    asset = asset or next(
        (case.vulnerable_address for case in selected if case.vulnerable_address),
        spec[0],
    )
    decision = authorize_active_testing(authz, asset)
    if decision.allowed:
        return ""
    return f"BLOCKED: {decision.status.value} for '{asset}': " + "; ".join(decision.blockers)


def cmd_fork_repro(args: argparse.Namespace) -> int:
    """Run declarative reproduction specs on a fork, with a patched control.

    Each case is data: the Foundry test is generated, not hand-written. A case is
    only ``REPRODUCED`` when the witness holds on the target and the patched
    control rejects it. A reproduction is not a priced finding.
    """
    from .repro import CASES, case as repro_case, load_specs, measure
    from .toolchain.enforce import self_test_record

    try:
        if args.list:
            for item in list(CASES) + load_specs(args.spec):
                print(f"{item.case_id}\t{item.title}")
            return 0
        selected = load_specs(args.spec)
        selected += [repro_case(case_id) for case_id in args.case]
        if not selected:
            selected = list(CASES)
    except (KeyError, OSError, ValueError) as exc:
        print(exc.args[0] if getattr(exc, "args", None) else str(exc), file=sys.stderr)
        return 2
    if args.limit:
        selected = selected[: args.limit]
    blocker = _fork_spec_blocker(selected, args.spec, args.authorization, args.asset)
    if blocker:
        print(blocker, file=sys.stderr)
        return 2
    rpc = args.rpc or os.environ.get("BLACKHEART_ETH_RPC", "")
    if not rpc:
        from .rpc import resolve_rpc

        resolution = resolve_rpc("mainnet")
        rpc = resolution.url or ""
        if not rpc:
            print(
                f"UNAVAILABLE: no RPC resolved ({resolution.error or 'no endpoint answered'})",
                file=sys.stderr,
            )
            return 2
    measurement = measure(
        selected,
        compatibility=self_test_record(),
        repository="blackheart",
        rpc_url=rpc,
        block=args.block,
    )
    if args.json:
        print(json.dumps(measurement.to_dict(), indent=2))
    else:
        print(measurement.render_markdown(), end="")
    if measurement.reproduced == measurement.total:
        return 0
    if measurement.reproduced == 0:
        return 2
    return 1


def cmd_autohunt(args: argparse.Namespace) -> int:
    """Autonomous hunt across in-scope targets; stop only for a human reviewer.

    Runs the external chain per target, grades each finding with the official
    bounty gate, and stops only when a candidate is payable or a reproduction
    awaits review. The operator's only job is to review what is surfaced.
    """
    from .autohunt import (
        AutoHuntConfig, Target, bounty_grade, external_chain_runner, run_autohunt,
    )
    from .models import ReviewIndependence

    if not getattr(args, "targets", None):
        print("autohunt needs --targets FILE (a JSON list of in-scope targets)",
              file=sys.stderr)
        return 2
    try:
        raw = json.loads(Path(args.targets).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"could not read targets: {exc}", file=sys.stderr)
        return 2
    entries = raw if isinstance(raw, list) else raw.get("targets", [])
    targets = [Target(component=t.get("component", ""), path=t.get("path", ""),
                      repository=t.get("repository", ""), commit=t.get("commit", ""),
                      compatibility=t.get("compatibility", ""))
               for t in entries]
    policy = None
    if getattr(args, "policy", None):
        try:
            policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"could not read policy: {exc}", file=sys.stderr)
            return 2
    independence = (ReviewIndependence.INDEPENDENT_MODEL.value
                    if getattr(args, "independent", False)
                    else ReviewIndependence.SAME_MODEL.value)

    def runner(target):
        return external_chain_runner(
            target, scanner=args.scanner, do_poc=getattr(args, "poc", False),
            findings_root=args.findings_dir, evidence_root=args.evidence_dir,
            reviewer=getattr(args, "reviewer", "") or "",
            review_independence=independence,
            verification_result=getattr(args, "verification_result", "") or "",
            max_depth=getattr(args, "depth", 4),
            timeout=getattr(args, "poc_timeout", 600))

    config = AutoHuntConfig(
        program=getattr(args, "program", "") or "", targets=targets,
        max_targets=getattr(args, "max_targets", 0),
        max_runtime_s=getattr(args, "max_runtime", 0.0),
        stop_on_awaiting_review=not getattr(args, "no_stop_on_review", False))
    result = run_autohunt(config, runner=runner,
                          grader=lambda f, t: bounty_grade(f, t, policy=policy))
    if getattr(args, "json", False):
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"autohunt: {result.reason} — {result.detail}")
        print(f"  targets tried: {result.targets_tried}  "
              f"blocked: {len(result.targets_blocked)}  "
              f"candidates: {result.candidates_seen}")
        for surface in result.surfaced:
            tag = "PAYABLE" if surface.payable else "REVIEW"
            print(f"  [{tag}] {surface.component}: {surface.disposition} — {surface.reason}")
            print(f"      {surface.review_hint}")
        if not result.surfaced:
            print("  nothing to review this pass; the operator's only job is review")
    return 0 if result.reason in ("PAYABLE_FOUND", "AWAITING_REVIEW") else 1


def cmd_impact(args: argparse.Namespace) -> int:
    """Pre-surface impact triage: is a claim even a security issue before review?"""
    from .impact import triage

    verdict = triage(impact=args.impact, surface=args.surface,
                     identifiers=args.identifiers or (), outcome=args.outcome or "")
    if args.json:
        print(json.dumps(verdict.as_dict(), indent=2))
    else:
        print(f"{verdict.disposition} — "
              f"{verdict.outcome or 'no unprivileged-attacker outcome'}")
        for reason in verdict.reasons:
            print(f"  - {reason}")
        if verdict.qualifies:
            print("  (a qualifying claim, still a lead until reproduced and reviewed)")
    return 0 if verdict.qualifies else 1


def cmd_agent(args: argparse.Namespace) -> int:
    """Human research loop: see every stack, hunt modelled ones, never lie."""
    from .agent import run_agent

    policy = None
    if args.policy:
        with open(args.policy, encoding="utf-8") as fh:
            policy = json.load(fh)
    result = run_agent(args.path, policy=policy, compatibility=args.compatibility or "",
                       program=args.program or "", repository=args.repository or "",
                       commit=args.commit or "", scanner=args.scanner, poc=args.poc,
                       max_targets=args.max_targets or 0)
    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"agent: {result.status} — {result.reason}")
        for s in result.stacks:
            tag = "MODELLED" if s.modelled else "UNMODELLED"
            print(f"  [{tag}] {s.language} ({s.production_files} production file(s))")
        if result.blind:
            print(f"  BLIND: {', '.join(result.blind)} — seen, not modelled "
                  "(never 'clean')")
    return 0 if result.status not in ("BLIND", "BLOCKED", "EMPTY") else 1


def cmd_drive(args: argparse.Namespace) -> int:
    """Self-directed loop: observe, certify, interrogate, ideate, plan, act.

    It decides the next thing to look at itself; the operator only reviews.
    It also routes to a read-only transaction replay (``--tx``) and a
    decompiled surface (``--decompiled``) instead of a source tree.
    """
    from .drive import drive

    if getattr(args, "tx", ""):
        from .debug_tx import build_debug, render_markdown

        payload = build_debug(args.tx, rpc=args.rpc, chain=args.chain)
        print(json.dumps(payload, indent=2) if args.json else render_markdown(payload))
        return 0 if payload.get("status") in ("OK", "TRACE_UNAVAILABLE") else 1

    if getattr(args, "decompiled", ""):
        from .improve.closed import analyze_closed

        text = Path(args.decompiled).read_text(encoding="utf-8", errors="replace")
        analysis = analyze_closed("", decompiled_text=text)
        if args.json:
            print(json.dumps(analysis.to_dict(), indent=2))
        else:
            print(f"decompiled surface: {analysis.contract} ({analysis.status})")
            for fn in analysis.functions:
                print(f"  {fn['signature']} [{fn['visibility']}]")
            print(f"  {analysis.reason}")
        return 0 if analysis.status == "SURFACE_ONLY" else 1

    if not args.path:
        print("drive: a path, --tx or --decompiled is required", file=sys.stderr)
        return 2

    result = drive(args.path, budget=args.budget, run_poc=args.poc,
                   protocol=args.protocol, max_depth=args.depth,
                   iterate=args.iterate,
                   findings_root=args.findings, evidence_root=args.evidence,
                   profile=args.profile, actor=args.actor,
                   frontend=getattr(args, "frontend", ""))
    # After modelling, automatically run the adversarial research campaign with
    # no class selection. ``--no-research`` skips it; a campaign error never
    # hides the drive result.
    campaign = None
    if not getattr(args, "no_research", False):
        from .research.campaign import render as _render_campaign
        from .research.campaign import run_campaign
        try:
            campaign = run_campaign(
                args.path, depth=args.depth,
                budget=getattr(args, "research_budget", 200_000))
        except Exception as exc:  # noqa: BLE001 -- a broken campaign never hides the drive
            if not args.json:
                print(f"research: campaign unavailable: {exc}", file=sys.stderr)
    if args.json:
        payload = result.as_dict()
        if campaign is not None:
            payload["research"] = campaign.to_dict()
        print(json.dumps(payload, indent=2))
    else:
        print(result.render())
        if campaign is not None:
            print()
            print(_render_campaign(campaign))
    return 0 if result.status not in ("BLOCKED", "NOT_VERIFIED", "UNMODELLED",
                                      "ERROR") else 1


def cmd_autonomy(args: argparse.Namespace) -> int:
    """Run an authorized mission across a scope, with no operator between phases.

    The authorization (program, authorizer, scope) and the total budget come
    from the spec. The mission refuses a target outside the scope, stops when
    the budget is spent, and never reports a lead as a confirmed finding.
    """
    from .autonomy import load_mission_spec, run_mission

    try:
        spec = load_mission_spec(args.spec)
    except (OSError, ValueError) as exc:
        print(f"mission: could not load spec: {exc}", file=sys.stderr)
        return 2
    if spec.program and not spec.known_issues:
        print("mission: a policy-gated mission needs the program's own "
              "known-issue corpus in the spec; run `blackheart preflight` and "
              "set `known_issues`", file=sys.stderr)
        return 2
    record = None
    if getattr(args, "compatibility", None):
        from .toolchain.enforce import load_record
        try:
            record = load_record(args.compatibility)
        except Exception as exc:  # noqa: BLE001 -- a bad record is a refusal
            print(f"mission: could not load compatibility record: {exc}",
                  file=sys.stderr)
            return 2
    report = run_mission(spec, compatibility=record)
    print(json.dumps(report.to_dict(), indent=2) if args.json else report.render())
    return 0 if report.verdict in ("FOUND", "NO_FINDING") else 1


def cmd_synthesis_metric(args: argparse.Namespace) -> int:
    """Measure the modelling rate and the unmodelled-construct histogram of a corpus.

    The rate is a model-coverage figure, never a safety claim. A path with no
    Solidity operations is reported as such and exits non-zero, so a mistyped
    path cannot read as a clean pass.
    """
    from .ingest.synthesis_metric import DEFAULT_EXCLUDES, measure_synthesis

    metric = measure_synthesis(
        args.path,
        exclude=tuple(DEFAULT_EXCLUDES) + tuple(args.exclude),
        max_files=args.max_files,
        worst=args.worst,
    )
    if args.json:
        print(json.dumps(metric.to_dict(), indent=2))
    else:
        print(metric.render())
    if not metric.operations:
        print("no Solidity operations were modelled under the path", file=sys.stderr)
        return 2
    return 0


def _synthesise_surface(report, *, args: argparse.Namespace, registry=None):
    """Synthesise every contract in a surface and (optionally) certify it.

    Shared by the Solidity and Vyper front ends so ``--synthesize`` means the
    same thing for both: a contract whose body cannot be modelled is a named
    coverage gap, never a silent no-op.
    """
    from .assurance.certify import CertifyConfig, certify
    from .ingest.model_coverage import coverage_for_contract
    from .ingest.solidity import tree_registry
    from .ingest.synthesize import synthesize
    from .toolchain.enforce import self_test_authority

    results: list[tuple] = []
    coverage: dict[str, dict] = {}
    symbolic: list[dict] = []
    if registry is None:
        registry = tree_registry(report.contracts)
    with self_test_authority("ingest-synth"):
        for contract in report.contracts:
            target, srep = synthesize(
                contract, registry=registry,
                solc_version=getattr(args, "solc_version", ""))
            coverage[contract.name] = coverage_for_contract(
                contract, srep, target, tree=registry).to_dict()
            if not getattr(args, "synthesize", False):
                continue
            if not target.ops():
                continue
            cert = certify(target, CertifyConfig(max_depth=args.depth, price_findings=False))
            results.append((srep, cert))
            if getattr(args, "symbolic", False):
                from .symbolic.executor import from_op_models, reachable_operations

                sym_ops, sym_unsupported = from_op_models(target.op_models())
                domains: dict[str, tuple[int, int]] = {}
                values: dict[str, tuple] = {}
                for spec in target.ops():
                    for name, vals in spec.param_domain.items():
                        if vals and all(isinstance(v, int) for v in vals):
                            lo, hi = min(vals), max(vals)
                            if name in domains:
                                lo = min(lo, domains[name][0])
                                hi = max(hi, domains[name][1])
                            domains[name] = (lo, hi)
                        else:
                            values[name] = tuple(vals)
                import contextlib

                from .symbolic.smt import use_smt

                smt_context = (use_smt(True) if getattr(args, "smt", False)
                               else contextlib.nullcontext())
                with smt_context:
                    reach = reachable_operations(
                        sym_ops, domains=domains, values=values,
                        max_depth=getattr(args, "symbolic_depth", 0) or args.depth,
                        max_paths=args.symbolic_paths,
                    )
                symbolic.append({
                    "contract": contract.name,
                    **reach.to_dict(),
                    "conversion_unsupported": sym_unsupported,
                })
    return results, coverage, symbolic


def _render_model_coverage(coverage: dict[str, dict]) -> str:
    from .ingest.model_coverage import render_gap

    lines = ["## Model coverage", ""]
    for name, cov in coverage.items():
        lines.append(f"### `{name}`")
        lines.append("")
        lines.append(f"- complete: {cov.get('complete')}")
        summary = cov.get("summary", {})
        lines.append(
            f"- reachable functions: {summary.get('modelled_functions', 0)}/"
            f"{summary.get('reachable_functions', 0)} modelled")
        for gap in (cov.get("gaps") or [])[:10]:
            lines.append(f"- gap: {render_gap(gap)}")
        for note in (cov.get("notes") or [])[:5]:
            lines.append(f"- note: {note}")
        lines.append("")
    return "\n".join(lines)


def cmd_ingest(args: argparse.Namespace) -> int:
    """Ingest a Solidity file or repo and emit the attack surface and candidate leads.

    With ``--synthesize`` it also builds an executable model from each contract's
    own functions and runs the bounded-exhaustive certifier on it. The model is a
    local pure-state simulation, never an execution against the target, so it runs
    under the self-test authority rather than a target-bound compatibility record.
    """
    from .ingest import (
        as_dict, assess_coverage, detect_language, evaluate, ingest, render_markdown,
        unread_sources,
    )

    tool_report = None
    if getattr(args, "provision", False) or getattr(args, "install_tools", False):
        from .toolchain.autoprovision import provision as provision_tools
        from .toolchain.autoprovision import render as render_tools

        tool_report = provision_tools(
            args.path, install=bool(getattr(args, "install_tools", False)))
        print(render_tools(tool_report), file=sys.stderr)
        if tool_report["status"] == "BLOCKED":
            return 2

    if getattr(args, "fetch_deps", False):
        from .ingest.fetch_deps import fetch_dependencies
        print(fetch_dependencies(args.path).render(), file=sys.stderr)

    language = getattr(args, "language", "auto")
    if language == "auto":
        language = detect_language(args.path)

    coverage = assess_coverage(
        args.path, language,
        allow_unscanned=tuple(getattr(args, "allow_unscanned", []) or ()),
    )
    if coverage.blocked:
        print(coverage.block_message(), file=sys.stderr)
        return 2

    if language == "java":
        from .ingest import evaluate_java, ingest_java
        from .ingest.report import java_as_dict, render_java_markdown

        java_report = ingest_java(args.path)
        java_flags = evaluate_java(java_report)
        payload = java_as_dict(java_report, java_flags)
        payload["language_coverage"] = coverage.to_dict()
        text = render_java_markdown(java_report, java_flags)
        allowed = {a.casefold() for a in (getattr(args, "allow_unscanned", []) or ())}
        not_read = tuple(
            n for n in unread_sources(args.path, "java")
            if not any(a in n.casefold() for a in allowed)
        )
        if not_read:
            payload["not_read"] = list(not_read)
            text += "\n## Not read\n\n" + "\n".join(f"- {n}" for n in not_read) + "\n"
        if args.json:
            text = json.dumps(payload, indent=2)
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8")
        print(text)
        return 1 if java_report.errors else 0

    if language == "csharp":
        from .ingest import evaluate_csharp, ingest_csharp
        from .ingest.report import csharp_as_dict, render_csharp_markdown

        csharp_report = ingest_csharp(args.path)
        csharp_flags = evaluate_csharp(csharp_report)
        payload = csharp_as_dict(csharp_report, csharp_flags)
        payload["language_coverage"] = coverage.to_dict()
        text = render_csharp_markdown(csharp_report, csharp_flags)
        allowed = {a.casefold() for a in (getattr(args, "allow_unscanned", []) or ())}
        not_read = tuple(
            n for n in unread_sources(args.path, "csharp")
            if not any(a in n.casefold() for a in allowed)
        )
        if not_read:
            payload["not_read"] = list(not_read)
            text += "\n## Not read\n\n" + "\n".join(f"- {n}" for n in not_read) + "\n"
        if args.json:
            text = json.dumps(payload, indent=2)
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8")
        print(text)
        return 1 if csharp_report.errors else 0

    if language == "php":
        from .ingest import evaluate_php, ingest_php
        from .ingest.report import php_as_dict, render_php_markdown

        php_report = ingest_php(args.path)
        php_flags = evaluate_php(php_report)
        payload = php_as_dict(php_report, php_flags)
        payload["language_coverage"] = coverage.to_dict()
        text = render_php_markdown(php_report, php_flags)
        allowed = {a.casefold() for a in (getattr(args, "allow_unscanned", []) or ())}
        not_read = tuple(
            n for n in unread_sources(args.path, "php")
            if not any(a in n.casefold() for a in allowed)
        )
        if not_read:
            payload["not_read"] = list(not_read)
            text += "\n## Not read\n\n" + "\n".join(f"- {n}" for n in not_read) + "\n"
        if args.json:
            text = json.dumps(payload, indent=2)
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8")
        print(text)
        return 1 if php_report.errors else 0

    if language in ("csharp", "ruby"):
        from .ingest.ledger_synth import synthesize_ledger

        ledger = synthesize_ledger(args.path, language)
        payload = {"language": language, "model": ledger.to_dict(),
                   "language_coverage": coverage.to_dict()}
        if args.json:
            text = json.dumps(payload, indent=2)
        else:
            lines = [f"# {language} ledger model", ""]
            target = ledger.target.name if ledger.target else "none"
            lines.append(f"- target: `{target}`")
            lines.append(f"- modelled: {', '.join(ledger.modelled) or 'none'}")
            for name, reason in ledger.unmodelled:
                lines.append(f"- UNMODELLED `{name}`: {reason}")
            for note in ledger.notes:
                lines.append(f"- note: {note}")
            text = "\n".join(lines) + "\n"
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8")
        print(text)
        return 0 if ledger.target else 1

    if language == "go":
        from .ingest import evaluate_go, ingest_go
        from .ingest.report import go_as_dict, render_go_markdown

        go_report = ingest_go(args.path)
        go_flags = evaluate_go(go_report)
        payload = go_as_dict(go_report, go_flags)
        payload["language_coverage"] = coverage.to_dict()
        text = render_go_markdown(go_report, go_flags)
        allowed = {a.casefold() for a in (getattr(args, "allow_unscanned", []) or ())}
        not_read = tuple(
            n for n in unread_sources(args.path, "go")
            if not any(a in n.casefold() for a in allowed)
        )
        if not_read:
            payload["not_read"] = list(not_read)
            text += "\n## Not read\n\n" + "\n".join(f"- {n}" for n in not_read) + "\n"
        if args.json:
            text = json.dumps(payload, indent=2)
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8")
        print(text)
        return 1 if go_report.errors else 0

    if language == "rust":
        from .ingest import evaluate_rust, ingest_rust
        from .ingest.report import render_rust_markdown, rust_as_dict

        rust_report = ingest_rust(args.path)
        excluded_programs: tuple[tuple[str, str], ...] = ()
        if args.program_id:
            rust_report, excluded_programs = rust_report.scope_to_programs(
                args.program_id
            )
        rust_flags = evaluate_rust(rust_report)
        payload = rust_as_dict(rust_report, rust_flags)
        payload["language_coverage"] = coverage.to_dict()
        payload["programs"] = [{"program_id": pid, "crate": crate}
                               for pid, crate in rust_report.programs]
        if args.program_id:
            payload["scope"] = {
                "program_ids": list(args.program_id),
                "excluded": [{"program_id": pid, "crate": crate}
                             for pid, crate in excluded_programs],
            }
        text = render_rust_markdown(
            rust_report, rust_flags, excluded_programs=excluded_programs
        )
        not_read = unread_sources(args.path, "rust")
        if not_read:
            payload["not_read"] = list(not_read)
            text += "\n## Not read\n\n" + "\n".join(f"- {n}" for n in not_read) + "\n"
        if args.json:
            text = json.dumps(payload, indent=2)
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8"
            )
        print(text)
        return 1 if rust_report.errors else 0

    if language == "vyper":
        from .ingest import evaluate_vyper, scan_vyper, vyper_as_dict
        from .ingest.vyper import render_vyper_markdown

        root = Path(args.path).expanduser()
        files = [root] if root.is_file() else sorted(root.rglob("*.vy"))
        pairs = []
        for path in files:
            report = scan_vyper(path.read_text(encoding="utf-8", errors="replace"), str(path))
            pairs.append((report, evaluate_vyper(report)))
        payload = {"surfaces": [vyper_as_dict(r, f) for r, f in pairs],
                   "language_coverage": coverage.to_dict()}
        text = "\n\n".join(render_vyper_markdown(r, f) for r, f in pairs) \
            or f"no .vy files found under {args.path!r}"
        unsupported = [flag for flag, on in (
            ("--exec", getattr(args, "exec", False)),
            ("--ir", getattr(args, "ir", False)),
            ("--compile", getattr(args, "compile", False)),
        ) if on]
        if unsupported:
            print(
                f"ingest {' '.join(unsupported)} is not supported for --language "
                "vyper: the model is certified locally, while Foundry execution, "
                "IR and compilation require Solidity",
                file=sys.stderr,
            )
            return 2
        if getattr(args, "synthesize", False) or getattr(args, "coverage", False):
            from .ingest.report import render_synthesis, synthesis_as_dict
            from .ingest.solidity import tree_registry

            surface_report, _unresolved, _leads = _ingest_vyper(args.path)
            results, model_coverage, symbolic = _synthesise_surface(
                surface_report, args=args,
                registry=tree_registry(surface_report.contracts))
            payload["model_coverage"] = model_coverage
            if getattr(args, "synthesize", False):
                payload["synthesis"] = synthesis_as_dict(results)
                text = text + "\n" + render_synthesis(results)
            else:
                text = text + "\n" + _render_model_coverage(model_coverage)
            if symbolic:
                payload["symbolic_reachability"] = symbolic
                text = text + "\n" + _render_symbolic_reachability(symbolic)
        if args.json:
            text = json.dumps(payload, indent=2)
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("surface.json" if args.json else "surface.md")).write_text(
                text + "\n", encoding="utf-8")
        print(text)
        return 1 if any(r.errors for r, _ in pairs) else 0

    if language == "unknown":
        from .ingest import language_census

        census = language_census(args.path)
        detail = (
            "both found: " + ", ".join(f"{n} {lang}" for lang, n in sorted(census.items()))
            if census else "no Solidity or Rust source found"
        )
        print(
            f"{detail} under {args.path!r}; pass --language to choose a scanner explicitly",
            file=sys.stderr,
        )
        return 2

    report = ingest(args.path)
    flags = evaluate(report)
    payload = as_dict(report, flags)
    payload["language_coverage"] = coverage.to_dict()
    if tool_report is not None:
        payload["toolchain"] = tool_report
    if getattr(args, "ir", False):
        from .ingest.ir import build_ir, compile_ast

        entry = Path(args.path).expanduser()
        if entry.is_file() and entry.suffix == ".sol":
            try:
                ast, sources = compile_ast(
                    entry, solc=getattr(args, "solc", "solc"),
                    include_paths=tuple(getattr(args, "include", []) or ()),
                    remappings=tuple(getattr(args, "remapping", []) or ()))
                payload["ir"] = build_ir(ast, sources).to_dict()
            except (OSError, RuntimeError, ValueError) as exc:
                payload["ir"] = {"error": str(exc), "status": "BLOCKED"}
        else:
            payload["ir"] = {
                "status": "BLOCKED",
                "error": "--ir currently requires a single .sol file; use `blackheart ir` for a tree",
            }
    text = render_markdown(report, flags)
    not_read = unread_sources(args.path, "solidity")
    if not_read:
        payload["not_read"] = list(not_read)
        text += "\n## Not read\n\n" + "\n".join(f"- {n}" for n in not_read) + "\n"

    if getattr(args, "synthesize", False) or getattr(args, "coverage", False):
        from .ingest.report import render_synthesis, synthesis_as_dict
        from .ingest.solidity import tree_registry

        registry = tree_registry(report.contracts)
        if language == "solidity" and Path(args.path).is_file():
            # A file is an entry point: its import closure holds the libraries
            # and bases its own calls name. Without them ``Lib.f`` cannot
            # resolve and a function that only uses a library read as a gap.
            try:
                closure_report, _unresolved = _ingest_with_imports(args.path)
            except Exception:  # noqa: BLE001 -- the scanned report still stands
                closure_report = None
            if closure_report is not None:
                registry = tree_registry(closure_report.contracts)
        results, coverage, symbolic = _synthesise_surface(
            report, args=args, registry=registry)
        payload["model_coverage"] = coverage
        if getattr(args, "synthesize", False):
            payload["synthesis"] = synthesis_as_dict(results)
            text = text + "\n" + render_synthesis(results)
            if getattr(args, "exec", False):
                from .ingest.execute import (
                    contract_path_for, execute_witness, read_solidity_sources,
                )
                from .toolchain.enforce import load_record

                if not getattr(args, "compatibility", None):
                    print(
                        "ingest --synthesize --exec needs --compatibility RECORD: the "
                        "Foundry run is an engine execution and must declare the stack it "
                        "was verified against (docs/SECURITY_TOOL_COMPATIBILITY.md, section E)",
                        file=sys.stderr,
                    )
                    return 2
                try:
                    record = load_record(args.compatibility)
                except (OSError, ValueError, TypeError) as exc:
                    print(f"could not load compatibility record: {exc}", file=sys.stderr)
                    return 2
                files = read_solidity_sources(args.path)
                execution: dict[str, dict] = {}
                for srep, cert in results:
                    if not getattr(cert, "violations", None):
                        execution[srep.contract] = {
                            "status": "SKIPPED", "detail": "no certifier violation"}
                        continue
                    execution[srep.contract] = execute_witness(
                        cert,
                        contract=srep.contract,
                        contract_path=contract_path_for(srep.path, args.path),
                        files=files,
                        compatibility=record,
                        repository=getattr(record, "repository", "") or "",
                        commit=getattr(record, "commit", "") or "",
                        timeout=getattr(args, "poc_timeout", 600),
                    )
                payload["execution"] = execution
                lines = ["## Execution-grade evidence (Foundry)", ""]
                for name in sorted(execution):
                    ex = execution[name]
                    lines.append(f"- `{name}`: {ex.get('status')} — {ex.get('detail', '')}")
                text = text + "\n" + "\n".join(lines) + "\n"
        else:
            text = text + "\n" + _render_model_coverage(coverage)
        if symbolic:
            payload["symbolic_reachability"] = symbolic
            text = text + "\n" + _render_symbolic_reachability(symbolic)

    compile_status = "OK"
    if getattr(args, "compile", False):
        from .ingest.compile import compile_project, models_from_compiled
        from .toolchain.enforce import load_record

        if not getattr(args, "compatibility", None):
            print(
                "ingest --compile needs --compatibility RECORD: the build is an engine "
                "execution and must declare the stack it was verified against "
                "(docs/SECURITY_TOOL_COMPATIBILITY.md, section E)",
                file=sys.stderr,
            )
            return 2
        try:
            record = load_record(args.compatibility)
        except (OSError, ValueError, TypeError) as exc:
            print(f"could not load compatibility record: {exc}", file=sys.stderr)
            return 2
        outcome = compile_project(
            args.path,
            compatibility=record,
            target_component=getattr(args, "target_component", "") or Path(args.path).resolve().name,
            repository=getattr(args, "repository", "") or "",
            commit=getattr(args, "commit", "") or "",
        )
        compile_status = outcome.status
        payload["compile"] = outcome.to_dict()
        lines = [f"## Compile ({outcome.tool or 'no tool'})", "",
                 f"- status: {outcome.status}", f"- {outcome.reason}"]
        if outcome.ok:
            for name in sorted(outcome.artifacts):
                lines.append(f"- artifact: {name}")
            for name, model in models_from_compiled(outcome).items():
                lines.append(f"- model {name}: {len(model.operations)} operation(s)")
        text = text + "\n" + "\n".join(lines) + "\n"

    if args.json:
        text = json.dumps(payload, indent=2)

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("surface.json" if args.json else "surface.md")).write_text(text + "\n", encoding="utf-8")

    print(text)
    # A compile that was blocked or did not finish is not a success.
    if compile_status in ("BLOCKED", "INCOMPLETE"):
        return 2
    # A flag is a lead, so finding leads is success. Ingest errors are not.
    return 1 if report.errors else 0


def cmd_funnel(args: argparse.Namespace) -> int:
    """Measure what a tree's model read, and what it derived from it.

    The denominator travels with the verdict: every contract is profiled by
    default, and a run that derived no property for any target fails closed
    (exit 2) -- a contract the model can read but cannot state a property about
    is not a clean target, it is a target with no hypothesis.
    """
    from .funnel import run_funnel

    try:
        report = run_funnel(args.source, contract=args.contract,
                            max_contracts=args.max_contracts,
                            deep=args.deep, compose=not args.no_compose)
    except ValueError as exc:
        print(f"funnel: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.render())
    return 2 if report.blocked() else 0


def cmd_depth_scan(args: argparse.Namespace) -> int:
    """Measure, per chain, the deepest layer BLACKHEART can run on a tree.

    Fail-closed by construction: a chain whose deepest layer is a rule pack or a
    spec replay is SHALLOW whatever its file count, and the command exits 2. A
    clean scan over a chain with no executable model is not a secure program.
    """
    from . import depth

    try:
        report = depth.scan(args.source)
    except NotADirectoryError as exc:
        print(f"depth-scan: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(depth.as_dict(report), indent=2))
    else:
        print(depth.render(report))
    return 0 if report.verdict == depth.DEEP else 2


def cmd_selfimprove(args: argparse.Namespace) -> int:
    """Install a chain's missing tools and scaffold its missing model.

    The operator's word is the only gate: with ``--authorized-by`` it acts
    unattended, recording every action in a hash-chained ledger. A scaffold is a
    plan, never a tier: the depth stays what ``depth-scan`` measured.
    """
    from . import selfimprove

    try:
        if args.apply:
            report = selfimprove.apply(
                args.source,
                root=args.root or ".",
                authorized_by=args.authorized_by,
                allow_remote_installer=args.allow_remote_installer,
            )
            print(selfimprove.render(report))
            return 2 if report.failed else 0
        actions = selfimprove.plan(args.source, root=args.root or ".")
    except selfimprove.SelfImproveNotAuthorized as exc:
        print(f"selfimprove: {exc}", file=sys.stderr)
        return 2
    for action in actions:
        print(f"{action.status:<9} {action.kind:<9} {action.target}")
        if action.detail:
            print(f"          {action.detail}")
    print("\nplan only: pass --apply --authorized-by NAME to act")
    return 0


def cmd_model_gaps(args: argparse.Namespace) -> int:
    """Rank a tree's unmodelled constructs by the bug classes they blind.

    A profile is a claim about code the model *read*. It therefore fails closed
    (exit 2) when it did not read the whole tree or did not model a single
    reachable operation -- a "no unmodelled statement" line over either state is
    a clean verdict over code the model never opened.
    """
    from .ingest.model_gap import profile_tree_detail

    detail = profile_tree_detail(
        args.path, contract=args.contract, limit=args.limit,
        fetch_deps=getattr(args, "fetch_deps", False))
    profile, profiled = detail.profile(), detail.profiled
    report = detail.fetch_report
    if args.json:
        payload = {"profiled": list(profiled), **profile.to_dict()}
        payload["total_contracts"] = detail.total_contracts
        payload["skipped_contracts"] = list(detail.skipped_contracts)
        payload["truncated"] = detail.truncated
        from .escalation import plan as plan_escalation

        payload["escalation"] = plan_escalation(profile).to_dict()
        if report is not None:
            payload["dependencies"] = report.to_dict()
        print(json.dumps(payload, indent=2))
        return 2 if (detail.truncated or not profiled) else 0
    if report is not None:
        print(report.render())
    print(profile.verdict_line())
    print(f"profiled {len(profiled)} contract(s); functions modelled "
          f"{profile.functions_modelled}/{profile.functions_total}")
    if detail.total_contracts == 0:
        print("model-gaps reads Solidity and Vyper only; this tree carried no "
              ".sol/.vy contract. For a Rust/Anchor or Go tree use "
              "`blackheart ingest` or `blackheart hunt --source`.", file=sys.stderr)
    if detail.truncated:
        print(f"TRUNCATED: profiled {len(profiled)} of {detail.total_contracts} "
              f"contract(s); {len(detail.skipped_contracts)} were never read "
              f"(raise --limit or pass --limit 0 for all). This profile is not "
              f"the tree's.", file=sys.stderr)
    if profile.resolved_dependencies or profile.dependency_gaps:
        print(f"resolved {profile.resolved_dependencies} dependency contract(s) "
              f"from lib/node_modules; {len(profile.dependency_gaps)} import(s) "
              f"still unresolved")
    for dep in profile.dependency_gaps:
        print(f"  dependency gap: {dep.get('import', '')} "
              f"(imported by {dep.get('imported_by', '')})")
        print(f"        remedy: {dep.get('remedy', '')}")
    for gap in profile.gaps:
        print(f"  {gap.count:4d}  {gap.construct:26s} blinds: "
              f"{', '.join(gap.blinds)}")
        if gap.examples:
            print(f"        e.g. {gap.examples[0]}")
    # Every gap carries the thing that can read it. Planning needs no tool and no
    # record, so an operator is never told "unmodelled" without being told what
    # reads it; --escalate installs what it can and runs the mapped engines.
    from .escalation import escalate, plan as plan_escalation, render as render_escalation

    # The remedies are narrowed to the engines the verified toolchain documents
    # for this tree's own stack, so a Vyper tree is never handed a Solidity-only
    # engine. An unreadable stack offers nothing and says so.
    try:
        from .toolchain.detect import detect_stack

        languages = tuple(entry.language.lower()
                          for entry in detect_stack(args.path).languages)
    except Exception:  # noqa: BLE001 -- detection is an enhancement, not a gate
        languages = ()
    ledger = plan_escalation(profile, languages=languages)
    if getattr(args, "escalate", False):
        ledger = escalate(
            args.path, profile,
            compatibility=getattr(args, "compatibility", "") or None,
            install=getattr(args, "install", False),
            languages=languages,
            target_component=getattr(args, "component", "") or "",
            repository=getattr(args, "repository", "") or "",
            commit=getattr(args, "commit", "") or "")
    print("")
    print(render_escalation(ledger))
    if args.json:
        pass
    if detail.truncated:
        return 2
    if not profiled:
        return 2
    if profile.functions_total and profile.functions_modelled == 0:
        return 2
    return 0


def cmd_blindspot(args: argparse.Namespace) -> int:
    """Fuzz the functions the source model could not read, against a control.

    A skipped statement is a blind spot, not a clean result. This turns each
    blind function into a target: the calldata comes from the function's own
    signature and the construct that defeated the model, and the differential
    runs at the bytecode level, where no source model is needed.
    """
    from .blindspot import blind_regions, run_campaign, seed_calldatas
    from .ingest.model_gap import profile_tree_detail

    detail = profile_tree_detail(args.source, contract=args.contract,
                                 limit=args.limit)
    regions = blind_regions(args.source, contract=args.contract,
                            limit=args.limit, detail=detail)
    calldatas: list[bytes] = []
    seen: set[bytes] = set()
    for region in regions:
        if len(calldatas) >= args.total:
            break
        surface = detail.registry.get(region.contract)
        if surface is None:
            continue
        for calldata in seed_calldatas(region, surface, budget=args.budget,
                                       seed=args.seed):
            if calldata in seen:
                continue
            seen.add(calldata)
            calldatas.append(calldata)
            if len(calldatas) >= args.total:
                break

    def read(value: str) -> bytes:
        if not value:
            return b""
        if Path(value).is_file():
            return _read_hex(value)
        text = value[2:] if value.startswith(("0x", "0X")) else value
        return bytes.fromhex("".join(text.split()))

    try:
        target, control = read(args.target_code), read(args.control_code)
    except (OSError, ValueError) as exc:
        print(f"could not read bytecode: {exc}", file=sys.stderr)
        return 2
    result = run_campaign(target, control, regions=regions,
                          calldatas=calldatas)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.verdict_line())
        for region in regions:
            print(f"  blind: {region.label()}  [{', '.join(region.constructs)}]")
        for divergence in result.divergences[:5]:
            print(f"  divergence ({divergence['kind']}): "
                  f"{divergence['calldata']}")
        if result.status in ("UNRESOLVED", "BLOCKED"):
            print("next: supply --target-code and --control-code (runtime "
                  "bytecode of the target and its patched twin); the calldata "
                  "plan above is derived from the blind functions")
    return {"DIVERGENCE": 0, "NO_BLIND_REGIONS": 0,
            "NO_DIVERGENCE": 1}.get(result.status, 2)


def cmd_interrogate(args: argparse.Namespace) -> int:
    """Derive the claims a codebase makes, then try to break each one.

    Every other command starts from a suspicion and looks for a witness. This
    one reads the code's own promises -- "only an authorized caller", "supply is
    conserved", "this cannot panic" -- and attacks each promise. A claim is
    never silently dropped: it is falsified, survived-within-this-check, or
    explicitly untestable, and every verdict names what it could not see.
    """
    from .ingest import assess_coverage, detect_language, unread_sources
    from .interrogate import as_dict, interrogate, render_markdown

    # The coverage gate runs before the scanner, so a partial scan is refused
    # rather than performed and then labelled.
    declared = getattr(args, "language", "auto")
    language = detect_language(args.path) if declared == "auto" else declared
    coverage = assess_coverage(
        args.path, language,
        allow_unscanned=tuple(getattr(args, "allow_unscanned", []) or ()),
    )
    if coverage.blocked:
        print(coverage.block_message(), file=sys.stderr)
        return 2
    verdicts, language, errors = interrogate(args.path, declared)
    if language in ("solidity", "rust", "go"):
        # A mixed tree is the easiest way to believe the ledger covered more than
        # it did; name the part that was not interrogated.
        allowed = {a.casefold() for a in (getattr(args, "allow_unscanned", []) or ())}
        errors = errors + tuple(
            n for n in unread_sources(args.path, language)
            if not any(a in n.casefold() for a in allowed)
        )
    payload = as_dict(verdicts, language, errors)
    payload["language_coverage"] = coverage.to_dict()
    text = render_markdown(verdicts, language, errors)

    if args.json:
        text = json.dumps(payload, indent=2)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("interrogation.json" if args.json else "interrogation.md")).write_text(
            text + "\n", encoding="utf-8"
        )
    print(text)
    # A falsified claim is a lead and the reason to keep going; a scan that could
    # not read the source is not success.
    return 1 if errors else 0


def cmd_dossier(args: argparse.Namespace) -> int:
    """One explorable view of a project: surface, leads, claims, flows, blind spots.

    A composition, not a new engine: it runs the scanner, the rule engine, the
    interrogation pass and the dataflow pass and ranks what they already report.
    Every item is a lead, never a finding.
    """
    from .dossier import build_dossier, render_markdown

    dossier = build_dossier(
        args.path,
        getattr(args, "language", "auto"),
        tuple(getattr(args, "allow_unscanned", []) or ()),
    )
    if dossier.get("blocked"):
        print(dossier.get("block_message", "blocked"), file=sys.stderr)
        return 2
    text = json.dumps(dossier, indent=2) if args.json else render_markdown(dossier)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("dossier.json" if args.json else "dossier.md")).write_text(
            text + "\n", encoding="utf-8")
    print(text)
    errors = (len(dossier.get("surface", {}).get("errors", []))
              + len(dossier.get("interrogation", {}).get("errors", [])))
    return 1 if errors else 0


def cmd_audit_coverage(args: argparse.Namespace) -> int:
    """Map an audit report onto the surface and rank the unaudited reachable surface."""
    from .audit_coverage import build_audit_coverage, render_markdown

    payload = build_audit_coverage(
        args.path,
        args.audit,
        getattr(args, "language", "auto"),
        tuple(getattr(args, "allow_unscanned", []) or ()),
    )
    if payload.get("blocked"):
        print(payload.get("block_message", "blocked"), file=sys.stderr)
        return 2
    text = json.dumps(payload, indent=2) if args.json else render_markdown(payload)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("audit-coverage.json" if args.json else "audit-coverage.md")).write_text(
            text + "\n", encoding="utf-8")
    print(text)
    return 0 if payload.get("supported", True) else 1


def cmd_debug_tx(args: argparse.Namespace) -> int:
    """Replay one transaction read-only and render its call tree."""
    from .debug_tx import build_debug, render_markdown

    payload = build_debug(args.hash, rpc=args.rpc, abi_path=args.abi,
                          chain=args.chain, timeout=args.timeout)
    text = json.dumps(payload, indent=2) if args.json else render_markdown(payload)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("debug-tx.json" if args.json else "debug-tx.md")).write_text(
            text + "\n", encoding="utf-8")
    print(text)
    return 0 if payload.get("status") in ("OK", "TRACE_UNAVAILABLE") else 1


def _trace_bytes(value: str) -> bytes:
    """A hex string (``0x...``) or a file path holding hex or raw bytes."""
    text = value.strip()
    if text.startswith("0x"):
        return bytes.fromhex(text[2:])
    path = Path(value)
    if path.exists():
        raw = path.read_bytes().strip()
        if raw.startswith(b"0x"):
            return bytes.fromhex(raw.decode("ascii")[2:])
        try:
            return bytes.fromhex(raw.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return raw
    return bytes.fromhex(text)


def _trace_int(value: str | None, default: int) -> int:
    if value is None:
        return default
    try:
        return int(value, 0)
    except ValueError:
        return int(value)


def cmd_debug_trace(args: argparse.Namespace) -> int:
    """Trace one message on the local EVM (offline) and render the call tree."""
    from .trace import render_markdown, trace_message

    try:
        code = _trace_bytes(args.code)
        calldata = _trace_bytes(args.calldata) if args.calldata else b""
    except ValueError as exc:
        print(f"trace: cannot read code/calldata as hex or a file: {exc}")
        return 2
    result = trace_message(
        code, calldata,
        caller=_trace_int(args.caller, 0xA11CE),
        value=_trace_int(args.value, 0),
        gas=_trace_int(args.gas, 1_000_000),
        collect_pcs=args.pcs,
    )
    text = json.dumps(result, indent=2) if args.json else render_markdown(result)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / ("trace.json" if args.json else "trace.md")).write_text(
            text + "\n", encoding="utf-8")
    print(text)
    return 0 if result.get("succeeded") else 1


def cmd_explore(args: argparse.Namespace) -> int:
    """Open an interactive shell (or run one query) over a project's surface."""
    from .explore import Session, repl

    session = Session(
        args.path,
        getattr(args, "language", "auto"),
        tuple(getattr(args, "allow_unscanned", []) or ()),
    )
    if session.blocked:
        print(session.block_message, file=sys.stderr)
        return 2
    if getattr(args, "query", None):
        print(session.dispatch(args.query))
        return 0
    return repl(session)


def cmd_mindset(args: argparse.Namespace) -> int:
    """Show the BLACKHEART identity and the attacker question every mission is run under."""
    from .mindset import (
        ATTACKER_QUESTION, BLACKHEART_PERSONA, COVERAGE_DOCTRINE, DOCTRINE,
        LEVER_DETAIL, MODEL_DOCTRINE, OPERATOR_AUTHORITY, ORACLE_DOCTRINE,
        OUTCOMES, PERSONA_TAGLINE, PERSONA_TRAITS, VALUE_DOCTRINE, apply_lens,
    )

    if args.question:
        print(ATTACKER_QUESTION)
        return 0
    if args.persona:
        print(BLACKHEART_PERSONA)
        return 0
    if args.lens_for:
        app = apply_lens(args.lens_for, texts=tuple(args.text or ()))
        print(json.dumps(app.to_dict(), indent=2))
        return 0
    payload = {
        "tagline": PERSONA_TAGLINE,
        "persona": BLACKHEART_PERSONA,
        "persona_traits": list(PERSONA_TRAITS),
        "question": ATTACKER_QUESTION,
        "outcomes": list(OUTCOMES),
        "levers": [
            {"name": l.name, "meaning": l.meaning, "examples": list(l.examples)}
            for l in LEVER_DETAIL
        ],
        "doctrine": list(DOCTRINE),
        "value_doctrine": list(VALUE_DOCTRINE),
        "coverage_doctrine": list(COVERAGE_DOCTRINE),
        "oracle_doctrine": list(ORACLE_DOCTRINE),
        "model_doctrine": list(MODEL_DOCTRINE),
        "operator_authority": list(OPERATOR_AUTHORITY),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    from .mindset import skill_document
    print(skill_document())
    return 0


def cmd_doctrine(args: argparse.Namespace) -> int:
    """Expose the operational doctrine: identity, lifecycle, gates, invariants."""
    from .doctrine import (
        doctrine_dict, doctrine_document, doctrine_prompt_block, phase,
    )

    if args.json:
        print(json.dumps(doctrine_dict(), indent=2, default=str))
        return 0
    if args.prompt:
        print(doctrine_prompt_block())
        return 0
    if args.phase:
        key = args.phase.upper()
        try:
            p = phase(key)
        except KeyError:
            from .doctrine import PHASE_BY_KEY
            print(f"unknown phase {args.phase!r}; known: {', '.join(PHASE_BY_KEY)}",
                  file=sys.stderr)
            return 2
        print(json.dumps(p.to_dict(), indent=2))
        return 0
    print(doctrine_document())
    return 0


def cmd_ast_synth(args: argparse.Namespace) -> int:
    """Synthesise a model from a solc AST, using the AST statement structure."""
    from .ingest.ast_synth import synthesize_ast_units
    from .pipeline import _load_ast_units, _read_source_files

    try:
        units = _load_ast_units(args.ast)
        files = _read_source_files(args.source)
        _target, report = synthesize_ast_units(
            units, files, contract_name=args.contract,
            solc_version=args.solc_version)
    except (OSError, ValueError, TypeError) as exc:
        print(f"AST synthesis failed: {exc}", file=sys.stderr)
        return 2
    payload = {
        "contract": report.contract,
        "path": report.path,
        "modelled_ops": list(report.modelled_ops),
        "unmodelled_ops": list(report.unmodelled_ops),
        "unmodelled_statements": list(report.unmodelled_statements),
        "invariants": list(report.invariants),
        "notes": list(report.notes),
        "model_coverage": report.model_coverage,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"{report.contract} ({report.path})")
        print(f"  modelled: {', '.join(report.modelled_ops) or '-'}")
        print(f"  unmodelled: {', '.join(report.unmodelled_ops) or '-'}")
        for statement in report.unmodelled_statements:
            print(f"    ! {statement}")
        print(f"  invariants: {', '.join(report.invariants) or '-'}")
        for note in report.notes:
            print(f"  - {note}")
    return 0 if report.modelled_ops else 2



def cmd_ir(args: argparse.Namespace) -> int:
    """Build the compiler-grade IR and interprocedural call graph."""
    from .ingest.ir import build_ir, compile_ast, load_ast

    try:
        if args.ast:
            ast = load_ast(args.ast)
            sources = {}
            if args.source:
                from .pipeline import _read_source_files
                sources = _read_source_files(args.source)
        else:
            ast, sources = compile_ast(
                args.source, solc=args.solc,
                include_paths=args.include or (), remappings=args.remapping or ())
        program = build_ir(ast, sources)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"IR build failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(program.to_dict(), indent=2))
    else:
        s = program.summary()
        print(f"IR: {s['contracts']} contract(s), {s['functions']} function(s)")
        print(f"  reachable={s['reachable_functions']} representable={s['representable_functions']} "
              f"unrepresentable={s['unrepresentable_functions']} edges={s['callgraph_edges']}")
        for contract in program.contracts:
            print(f"  {contract.name}: {len(contract.functions)} function(s)")
            for fn in contract.functions:
                if fn.reachable and not fn.representable:
                    print(f"    ! {fn.name}: {'; '.join(fn.reasons) or 'unmodelled'}")
    return 0 if program.summary()["representable_functions"] else 2


def cmd_svm(args: argparse.Namespace) -> int:
    """Study a Solana target, then probe it -- but only if the study survived."""
    import json as _json
    import sys as _sys
    from pathlib import Path as _Path

    from .svm import (
        AltTable, StudyError, StudyReport, SvmRpc, SvmRpcError, probe,
        require_studied, study,
    )

    action = getattr(args, "svm_action", None)
    rpc_url = getattr(args, "rpc", None)

    if action == "alt":
        if not rpc_url:
            print("svm alt: an RPC endpoint is required (--rpc)", file=_sys.stderr)
            return 2
        try:
            table = AltTable.from_bytes(
                args.address, SvmRpc(rpc_url).account_bytes(args.address))
        except (SvmRpcError, ValueError) as exc:
            print(f"svm alt: {exc}", file=_sys.stderr)
            return 2
        if args.json:
            print(_json.dumps({"address": table.address,
                               "addresses": list(table.addresses)}, indent=2))
        else:
            for index, address in enumerate(table.addresses):
                print(f"[{index}] {address}")
        return 0

    if action == "study":
        report = study(
            args.hypothesis, path=args.path, rpc_url=rpc_url, program=args.program,
            market=args.market, alt=args.alt, cpi_offset=args.cpi_offset,
            emissions_offset=args.emissions_offset,
        )
        if args.out:
            report.save(args.out)
        if args.json:
            print(report.dumps())
        else:
            print(f"hypothesis: {report.hypothesis}")
            print(f"status:     {report.status}")
            for claim in report.claims:
                print(f"  {claim.outcome:11} {claim.statement}")
                print(f"              {claim.evidence}")
        return {"SURVIVED": 0, "REFUTED": 1}.get(report.status, 2)

    if action == "probe":
        try:
            report = StudyReport.load(args.study) if args.study else None
            require_studied(report, path=args.path)
        except (StudyError, OSError, ValueError) as exc:
            print(f"svm probe refused: {exc}", file=_sys.stderr)
            return 2
        try:
            spec = _json.loads(_Path(args.spec).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"svm probe: cannot read spec: {exc}", file=_sys.stderr)
            return 2
        result = probe(spec, rpc_url)
        if args.json:
            print(_json.dumps(result.to_dict(), indent=2))
        else:
            print(f"{result.verdict}: {result.detail}")
            for line in result.logs[:12]:
                print(f"  {line}")
        return {"PASS": 0, "FAIL": 1}.get(result.verdict, 2)

    print("svm: choose study, probe or alt", file=_sys.stderr)
    return 2

def cmd_belief(args: argparse.Namespace) -> int:
    """Falsify the target's claims; refuse to proceed on an untested belief."""
    from pathlib import Path

    from .belief import BeliefError, BeliefLedger, believe, require_belief

    path = Path(args.path)
    if not path.exists():
        print(f"path not found: {path}", file=sys.stderr)
        return 2
    if args.check:
        try:
            payload = json.loads(Path(args.check).read_text(encoding="utf-8"))
            ledger = BeliefLedger.from_dict(payload)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            print(f"cannot read ledger: {exc}", file=sys.stderr)
            return 2
        try:
            require_belief(path, ledger)
        except BeliefError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(f"BELIEF OK: {path} was falsified "
              f"({len(ledger.believed)} believed, {len(ledger.refuted)} refuted)")
        return 0
    ledger = believe(path, language=args.language)
    if args.out:
        Path(args.out).write_text(json.dumps(ledger.to_dict(), indent=2),
                                  encoding="utf-8")
    if args.json:
        print(json.dumps(ledger.to_dict(), indent=2))
    else:
        print(f"{ledger.status}: {ledger.root} ({ledger.language})")
        print(f"  believed: {len(ledger.believed)}")
        for claim in ledger.believed:
            print(f"    + {claim.statement}  [{claim.location}]")
        print(f"  refuted: {len(ledger.refuted)}")
        for claim in ledger.refuted:
            print(f"    ! {claim.statement}  [{claim.location}]")
        print(f"  untestable: {len(ledger.untestable)}")
        for claim in ledger.untestable:
            print(f"    ? {claim.statement}  [{claim.location}]")
        for reason in ledger.reasons:
            print(f"  - {reason}")
    return 0 if ledger.tested else 2


def cmd_intake(args: argparse.Namespace) -> int:
    """Traverse any tree and report what can and cannot be modelled."""
    from pathlib import Path

    from .intake import DEFAULT_SKIP_DIRS, intake

    path = Path(args.path)
    if not path.exists():
        print(f"path not found: {path}", file=sys.stderr)
        return 2
    skip = frozenset(DEFAULT_SKIP_DIRS | set(args.skip_dir or ()))
    result = intake(path, max_file_bytes=args.max_file_bytes,
                    allow_unscanned=tuple(args.allow_unscanned or ()),
                    skip_dirs=skip)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"{result.status}: {result.root}")
        print(f"  production files: {sum(result.languages.values())} across "
              f"{len(result.languages)} language(s)")
        for report in result.reports:
            line = (f"  [{report.status}] {report.language}: {report.files} file(s), "
                    f"{report.units} unit(s)")
            if report.errors:
                line += f", {len(report.errors)} error(s)"
            print(line)
        for reason in result.reasons:
            print(f"  - {reason}")
        print(f"  skipped dirs: {len(result.skipped_dirs)}")
    return 0 if result.status in ("COMPLETE", "PARTIAL") else 2


def _math_invariant(spec: str):
    """``kind:expr[:other][:tol]`` -> a MathInvariant.

    For ``rounding`` the fields are ``kind:integer-expr[:exact-expr]:up|down``:
    the integer run evaluates the first expression, the exact run the second
    (the first again when it is omitted), and the direction is the last field.
    """
    from fractions import Fraction

    from .mathref import MathInvariant

    parts = spec.split(":")
    if len(parts) < 2:
        raise ValueError(f"invariant {spec!r} needs kind:expr")
    kind, expr = parts[0].strip(), parts[1].strip()
    other = parts[2].strip() if len(parts) > 2 else ""
    direction = ""
    tol = Fraction(0)
    if kind == "rounding":
        if len(parts) >= 4:
            direction = parts[3].strip()
        else:
            direction, other = other, ""
    elif len(parts) > 3 and parts[3].strip():
        tol = Fraction(parts[3].strip())
    return MathInvariant(
        inv_id=f"{kind}-{expr}"[:60], title=spec, kind=kind, expr=expr,
        other=other, tol=tol, direction=direction)


def _math_params(specs) -> dict[str, tuple[int, ...]]:
    out: dict[str, tuple[int, ...]] = {}
    for spec in specs or ():
        if "=" not in spec:
            raise ValueError(f"--param {spec!r} needs name=v1,v2,...")
        name, values = spec.split("=", 1)
        out[name.strip()] = tuple(int(v.strip(), 0) for v in values.split(",") if v.strip())
    return out


def cmd_math(args: argparse.Namespace) -> int:
    """Exact-rational differential: the contract's integer maths vs a Fraction."""
    from .mathref import ModelError, extract_function, run_math
    from .invariants.math_targets import MATH_MODELS, model_for, models

    action = getattr(args, "math_cmd", "")
    derived: tuple[str, ...] = ()
    binding = None
    if action == "models":
        rows = models()
        if args.json:
            print(json.dumps([{"name": m.name, "params": [p.name for p in m.params],
                               "invariants": [i.inv_id for i in m.invariants],
                               "provenance": m.provenance} for m in rows], indent=2))
            return 0
        for model in rows:
            params = ", ".join(p.name for p in model.params)
            print(f"{model.name:26s} params: {params}")
            for inv in model.invariants:
                print(f"    {inv.inv_id:26s} {inv.kind:9s} {inv.expr} "
                      f"{'<= ' + inv.other if inv.other else ''}")
            print(f"    provenance: {model.provenance}")
        return 0
    ranges: dict[str, tuple[int, int]] = {}
    for spec in getattr(args, "domain", []) or ():
        if "=" not in spec or ":" not in spec.split("=", 1)[1]:
            print(f"math: --domain {spec!r} needs NAME=LO:HI", file=sys.stderr)
            return 2
        name, span = spec.split("=", 1)
        lo, hi = span.split(":", 1)
        try:
            ranges[name.strip()] = (int(lo.strip(), 0), int(hi.strip(), 0))
        except ValueError:
            print(f"math: --domain {spec!r} needs integers", file=sys.stderr)
            return 2
    if action == "run":
        try:
            model = model_for(args.model)
        except KeyError:
            print(f"math: no model {args.model!r}; known: "
                  f"{', '.join(sorted(MATH_MODELS))}", file=sys.stderr)
            return 2
    elif action == "source":
        try:
            invariants = tuple(_math_invariant(s) for s in args.invariant)
            sweep = _math_params(args.param)
        except ValueError as exc:
            print(f"math: {exc}", file=sys.stderr)
            return 2
        extracted = extract_function(
            args.path, args.function, contract=args.contract,
            params=sweep, invariants=invariants, wrap=args.wrap)
        if not extracted.ok:
            if args.json:
                print(json.dumps({
                    "verdict": "UNMODELLED",
                    "reason": extracted.reason,
                    "gaps": [g.label() for g in extracted.gaps],
                }, indent=2))
                return 2
            print(f"UNMODELLED -- {extracted.reason}")
            for gap in extracted.gaps:
                print(f"  gap: {gap.label()}")
            return 2
        model = extracted.model
        derived = extracted.derived_params
        if getattr(args, "deployment", ""):
            from .mathref import bind_math_source
            try:
                record = json.loads(Path(args.deployment).read_text(
                    encoding="utf-8"))
            except (OSError, ValueError) as exc:
                print(f"math: cannot read {args.deployment}: {exc}",
                      file=sys.stderr)
                return 2
            binding = bind_math_source(record, component=extracted.contract,
                                       files=[args.path])
    else:
        print("usage: blackheart math {models,run,source}", file=sys.stderr)
        return 2
    try:
        if getattr(args, "prove", False):
            from .mathref.prove import prove_math
            result = prove_math(model, domain=ranges or None, budget=args.budget,
                                binding=(binding.to_dict() if binding else None))
        else:
            result = run_math(model, budget=args.budget,
                              binding=(binding.to_dict() if binding else None))
    except ModelError as exc:
        print(f"math: the model is wrong: {exc}", file=sys.stderr)
        return 2
    if args.json:
        payload = result.to_dict()
        if derived:
            payload["derived_grid"] = list(derived)
        if action == "source" and (extracted.signed_params
                                   or extracted.signed_locals):
            payload["signed"] = {"params": list(extracted.signed_params),
                                 "locals": list(extracted.signed_locals)}
        print(json.dumps(payload, indent=2))
    else:
        print(result.verdict_line())
        if derived:
            print(f"  grid: derived for {', '.join(derived)} "
                  f"(declare --param to override)")
        if action == "source" and extracted.signed_params:
            print(f"  domain: signed parameter(s) "
                  f"{', '.join(extracted.signed_params)} swept over the "
                  f"non-negative grid only; the model is unsigned")
        if action == "source" and extracted.signed_locals:
            print(f"  domain: signed local(s) "
                  f"{', '.join(extracted.signed_locals)}; the unsigned model "
                  f"reverts where the value goes negative")
        for witness in result.witnesses:
            params = ", ".join(f"{k}={v}" for k, v in witness.params.items())
            print(f"  {witness.inv_id}: {params} -> integer {witness.int_value}, "
                  f"exact {witness.exact_value} ({witness.attribution})")
        if result.verdict != "WITNESS":
            print(f"  checked {result.checked} input(s); integer-vs-exact max "
                  f"error {result.max_relative_error}; unsupported "
                  f"{result.unsupported}, reverts {result.reverts}")
    return 2 if result.verdict in ("INCOMPLETE", "UNMODELLED", "BLOCKED",
                                   "UNPROVEN") else 0


def cmd_financial(args: argparse.Namespace) -> int:
    """The financial-model class: list it, detect its shape, price a declared model."""
    from pathlib import Path

    from .financial import (FINANCIAL_CLASSES, detect_financial_model, stress_model)

    action = getattr(args, "financial_command", "") or getattr(
        args, "financial_cmd", "")
    if action == "incentives":
        from .financial.incentives import (INCOMPLETE as INC_INCOMPLETE,
                                           check_incentives)
        from .manipulation.sandbox import Scenario

        text = sys.stdin.read() if args.scenario == "-" else Path(
            args.scenario).read_text(encoding="utf-8")
        try:
            base = Scenario.from_dict(json.loads(text))
            space: dict[str, list] = {}
            for spec in args.space:
                key, _, values = spec.partition("=")
                space[key] = [int(v.strip(), 0) for v in values.split(",") if v.strip()]
        except (ValueError, KeyError) as exc:
            print(f"financial incentives: {exc}", file=sys.stderr)
            return 2
        result = check_incentives(base, space, limit=args.limit)
        print(json.dumps(result.to_dict(), indent=2) if args.json else result.line())
        return 2 if result.verdict == INC_INCOMPLETE else 0
    if action == "classes":
        payload = [{
            "kind": c.kind, "title": c.title, "question": c.question,
            "model_defect": c.model_defect, "signals": list(c.signals),
            "needs_code_bug": c.needs_code_bug,
            "market_move_required": c.market_move_required,
            "invariant": c.invariant, "honest_limit": c.honest_limit,
            "reference": c.reference,
        } for c in FINANCIAL_CLASSES]
        if getattr(args, "json", False):
            print(json.dumps(payload, indent=2))
            return 0
        for item in FINANCIAL_CLASSES:
            print(f"{item.kind}: {item.title}")
            print(f"  question: {item.question}")
            print(f"  model defect: {item.model_defect}")
            print(f"  invariant: {item.invariant}")
            print(f"  market move required: {item.market_move_required}")
            print(f"  code bug required: {'yes' if item.needs_code_bug else 'no'}")
            print(f"  signals: {'; '.join(item.signals)}")
            print(f"  limit: {item.honest_limit}")
            if item.reference:
                print(f"  reference: {item.reference}")
        return 0

    if action == "detect":
        from .control import load_source_tree

        root = Path(args.path)
        if root.is_file():
            files = {str(root): root.read_text(encoding="utf-8", errors="replace")}
        elif root.is_dir():
            files = load_source_tree(root)
        else:
            print(f"no such path: {args.path}", file=sys.stderr)
            return 2
        leads = []
        for name, text in sorted(files.items()):
            leads.extend(detect_financial_model(text, str(name)))
        payload = [lead.to_dict() for lead in leads]
        if getattr(args, "json", False):
            print(json.dumps({"leads": payload, "files_read": len(files)}, indent=2))
            return 0
        for lead in leads:
            print(lead.render())
        print(f"{len(leads)} financial-model lead(s) from {len(files)} source file(s); "
              "a lead is not a finding -- run `blackheart financial stress` on the model "
              "and prove it with a reproduction")
        return 0

    if action == "stress":
        spec: dict[str, object] = {}
        if args.model:
            try:
                raw = (sys.stdin.read() if args.model == "-"
                       else Path(args.model).read_text(encoding="utf-8"))
                spec = json.loads(raw)
            except (OSError, json.JSONDecodeError) as exc:
                print(f"cannot read the model: {exc}", file=sys.stderr)
                return 2
        if args.kind:
            spec["model"] = args.kind
        for key in ("pay_rate", "book_rate", "capital"):
            value = getattr(args, key)
            if value is not None:
                spec[key] = value
        if args.loops:
            spec["loops"] = args.loops
        result = stress_model(spec)
        if getattr(args, "json", False):
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(result.render())
        return 0 if result.verdict != "INCOMPLETE" else 2

    print("usage: blackheart financial {classes,detect,stress}", file=sys.stderr)
    return 2


def _cmd_manipulation_probe(args: argparse.Namespace) -> int:
    """Run a lead's probe as a declarative, compatibility-gated fork scenario."""
    from pathlib import Path

    from .manipulation import BY_ID
    from .manipulation.prober import probe_template, render_probe, run_probe

    if args.lead not in BY_ID:
        print(f"unknown lead {args.lead!r}; see `manipulation catalog`",
              file=sys.stderr)
        return 2
    if args.template:
        print(json.dumps(probe_template(args.lead), indent=2))
        return 0
    if not args.scenario:
        print("probe needs --scenario FILE (or --template for a skeleton); the "
              "probe text names the test", file=sys.stderr)
        return 2
    try:
        payload = json.loads(Path(args.scenario).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read scenario: {exc}", file=sys.stderr)
        return 2
    if args.render:
        try:
            print(render_probe(payload))
        except ValueError as exc:
            print(f"scenario is invalid: {exc}", file=sys.stderr)
            return 2
        return 0
    record = None
    if args.compatibility:
        from .toolchain.enforce import load_record

        try:
            record = load_record(args.compatibility)
        except Exception as exc:  # noqa: BLE001
            print(f"could not load compatibility record: {exc}", file=sys.stderr)
            return 2
    run = run_probe(
        args.lead, payload, compatibility=record,
        target_component=args.target_component or args.lead,
        repository=args.repository, commit=args.commit, rpc_url=args.rpc,
        block=args.block, timeout=args.timeout)
    if args.json:
        print(json.dumps(run.to_dict(), indent=2))
    else:
        print(f"[{run.status}] {run.lead}: {run.detail}")
        print(f"  honesty: {run.to_dict()['honesty']}")
    return 0 if run.status in ("PASS", "FAIL") else 2


def cmd_falsify(args: argparse.Namespace) -> int:
    """Settle a hypothesis with a runnable probe; a refutation is remembered."""
    from pathlib import Path

    from .drive.falsify import ProbeLedger, remember_probe, settle, settle_spec
    from .research import ResearchMemory

    action = getattr(args, "falsify_cmd", "run")
    memory = ResearchMemory(args.memory, engagement=args.engagement)
    ledger = ProbeLedger()

    if action == "record":
        probe = settle(hypothesis_id=args.hypothesis_id, claim=args.claim,
                       command=args.command, expected=args.expected,
                       ran=args.ran, exit_code=args.exit, observed=args.observed)
    else:  # run
        try:
            spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read spec: {exc}", file=sys.stderr)
            return 2
        record = None
        if args.compatibility:
            from .toolchain.enforce import load_record

            try:
                record = load_record(args.compatibility)
            except Exception as exc:  # noqa: BLE001
                print(f"could not load compatibility record: {exc}", file=sys.stderr)
                return 2
        probe = settle_spec(
            spec, compatibility=record,
            target_component=args.target_component or str(spec.get("lead", "")),
            repository=args.repository, commit=args.commit, rpc_url=args.rpc,
            block=args.block, timeout=args.timeout)
    ledger.record(probe)
    record_id = remember_probe(
        probe, memory,
        target=getattr(args, "repository", "") or probe.hypothesis_id)
    if args.json:
        print(json.dumps({"probe": probe.as_dict(),
                          "summary": ledger.summary(),
                          "memory_record": record_id}, indent=2))
    else:
        print(f"[{probe.status}] {probe.hypothesis_id}: {probe.detail}")
        print(f"  run: {probe.command}")
        if record_id:
            print(f"  remembered: {record_id}")
    return 0 if probe.status in ("CONFIRMED", "REFUTED") else 2


def cmd_metamorphic(args: argparse.Namespace) -> int:
    """Compare two executions that should be equal; flag the actor who gains.

    A divergence is a lead, never a finding. ``NO_DIVERGENCE`` means the bounded
    relation set found nothing -- not that the target is safe -- and exits 0.
    """
    from .metamorphic import MetamorphicConfig, run_metamorphic

    seed: dict[str, int] = {}
    for item in (getattr(args, "seed", None) or []):
        actor, sep, value = str(item).partition("=")
        if not sep:
            print(f"metamorphic: --seed {item!r} is not ACTOR=INTEGER",
                  file=sys.stderr)
            return 2
        try:
            seed[actor.strip()] = int(value)
        except ValueError:
            print(f"metamorphic: --seed {item!r} is not ACTOR=INTEGER",
                  file=sys.stderr)
            return 2

    cfg = MetamorphicConfig(abs_tol=getattr(args, "abs_tol", 0),
                            rel_tol=getattr(args, "tol", 1e-9),
                            max_plans=getattr(args, "max_plans", 120),
                            seed=seed)
    source = getattr(args, "source", None)
    target = getattr(args, "target", None)
    fork_spec = getattr(args, "fork", None)
    if sum(bool(x) for x in (source, target, fork_spec)) != 1:
        print("metamorphic: exactly one of --source, --target or --fork is required",
              file=sys.stderr)
        return 2
    try:
        if fork_spec:
            from .metamorphic.fork import run_fork_spec

            report = run_fork_spec(fork_spec, cfg, rpc=getattr(args, "rpc", None),
                                   block=getattr(args, "block", None))
        elif target:
            from .invariants.registry import make_target
            from .toolchain.enforce import self_test_authority

            with self_test_authority(str(target)):
                report = run_metamorphic(make_target(str(target)), cfg)
        else:
            from .ingest.source_model import derive_model_target, source_authority

            with source_authority():
                derived = derive_model_target(str(source),
                                              contract=getattr(args, "contract", ""))
                report = run_metamorphic(derived.target, cfg)
    except KeyError as exc:
        print(f"metamorphic: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 -- ModelNotDerivable and gate refusals
        print(f"metamorphic: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if getattr(args, "json", False):
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.render())
    if report.verdict == "LEAD":
        return 1
    if report.verdict == "INCOMPLETE":
        return 2
    return 0


def cmd_manipulation(args: argparse.Namespace) -> int:
    """Manipulation ideation: catalog, surface match, chains, and an honest plan."""
    from pathlib import Path

    from .ingest.solidity import scan_source
    from .manipulation import (
        BY_FAMILY,
        CATALOG,
        build_plan,
        compose_chains,
        match_contracts,
        validate_catalog,
    )
    from .manipulation.catalog import MANIPULATION_DOCTRINE

    action = getattr(args, "manip_cmd", "catalog")
    if action == "model":
        from .manipulation.model import parse_declared, run_model

        try:
            declared = parse_declared(getattr(args, "param", None))
        except ValueError as exc:
            print(f"bad --param: {exc}", file=sys.stderr)
            return 2
        try:
            result = run_model(args.source, args.contract, args.control_source,
                               args.control_contract, declared)
        except FileNotFoundError as exc:
            print(f"source not found: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            target = result.target
            print(f"target: {target.target.contract} ({target.target.protocol_class}) "
                  f"{target.target.path}")
            print(f"primitive: {target.primitive}")
            declared_params = [p for p in target.target.parameters
                               if p.source.startswith("declared:")]
            if declared_params:
                print("declared by the operator (not read from the source or the "
                      "chain): "
                      + ", ".join(f"{p.name}={p.value}" for p in declared_params))
            print(f"target status: {target.status}  {target.detail}")
            if result.control:
                control = result.control
                print(f"control: {control.target.contract} "
                      f"({control.target.protocol_class}) status {control.status}  "
                      f"{control.detail}")
            print(f"verdict: {result.verdict}")
            print(result.honesty)
        return {"LEAD": 0, "LEAD_UNCONTROLLED": 1, "NO_LEAD": 1}.get(result.verdict, 2)
    if action == "probe":
        return _cmd_manipulation_probe(args)
    if action == "catalog":
        problems = validate_catalog()
        if problems:
            print("catalog is not sound:", file=sys.stderr)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            return 2
        primitives = BY_FAMILY[args.family] if args.family else CATALOG
        if args.json:
            print(json.dumps({"doctrine": MANIPULATION_DOCTRINE,
                              "primitives": [p.to_dict() for p in primitives]},
                             indent=2))
            return 0
        print(MANIPULATION_DOCTRINE)
        print()
        for p in primitives:
            print(f"[{p.family}] {p.id} -- {p.name}")
            print(f"  mechanism: {p.mechanism}")
            print(f"  impact:    {p.impact}")
            print(f"  probe:     {p.probe}")
            print(f"  limit:     {p.limitations}")
        return 0

    source = Path(args.source)
    if not source.exists():
        print(f"source not found: {source}", file=sys.stderr)
        return 2
    files = sorted(source.rglob("*.sol")) if source.is_dir() else [source]
    if not files:
        print(f"no .sol files under {source}", file=sys.stderr)
        return 2
    contracts = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"cannot read {path}: {exc}", file=sys.stderr)
            return 2
        contracts.extend(scan_source(text, str(path)))
    if args.contract:
        contracts = [c for c in contracts if c.name == args.contract]
    if not contracts:
        print(f"no contract matched {args.contract!r}", file=sys.stderr)
        return 2

    reports = list(match_contracts(contracts))
    if action == "match":
        if args.json:
            print(json.dumps([r.to_dict() for r in reports], indent=2))
        else:
            for report in reports:
                print(f"# {report.target}")
                if not report.candidates:
                    print("  no manipulation lead")
                for c in report.candidates:
                    print(f"  [{c.status}] {c.primitive.id} ({c.score}) -- "
                          f"{c.primitive.impact}")
                    for reason in c.reasons[:3]:
                        print(f"      {reason}")
        return 0 if any(r.leads for r in reports) else 2

    chains_by_target = {r.target: compose_chains(r, max_steps=args.max_steps)
                        for r in reports}
    if action == "chains":
        payload = [{"target": r.target,
                    "chains": [c.to_dict() for c in chains_by_target[r.target]]}
                   for r in reports]
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            for item in payload:
                print(f"# {item['target']}")
                if not item["chains"]:
                    print("  no chain composed")
                for chain in item["chains"]:
                    print(f"  [{chain['score']}] {chain['rationale']}")
                    print(f"      probe: {chain['probe']}")
        return 0 if any(chains_by_target.values()) else 2

    plans = [build_plan(r, chains_by_target[r.target]) for r in reports]
    if action == "record":
        from .findings import FindingRepository
        from .manipulation.finding import write_plan_findings

        repo = FindingRepository(args.findings, args.findings_name)
        written = []
        for plan in plans:
            for record in write_plan_findings(repo, plan, repository=args.repository):
                written.append({"finding_id": record.finding_id,
                                "title": record.title, "verdict": record.status})
        if args.json:
            print(json.dumps({"repository": str(args.findings),
                              "recorded": written}, indent=2))
        else:
            print(f"recorded {len(written)} lead(s) in {args.findings}")
            for item in written:
                print(f"  [{item['verdict']}] {item['finding_id']} -- {item['title']}")
        return 0 if written else 2

    if args.json:
        print(json.dumps([p.to_dict() for p in plans], indent=2))
    else:
        for plan in plans:
            print(f"# {plan.target}")
            print(f"question: {plan.question}")
            for lead in plan.leads:
                print(f"  LEAD {lead['id']} ({lead['score']}) -- {lead['impact']}")
                print(f"    probe: {lead['probe']}")
                for ev in lead["evidence"][:3]:
                    print(f"    evidence: {ev}")
            for chain in plan.chains:
                print(f"  CHAIN [{chain['score']}] {chain['rationale']}")
            if plan.untestable:
                print(f"  untestable: {', '.join(u['id'] for u in plan.untestable)}")
            print(f"  honesty: {plan.honesty}")
    return 0 if any(p.leads for p in plans) else 2


def cmd_compat(args: argparse.Namespace) -> int:
    """Language-aware tool compatibility: registry, stack detection, gate, statuses."""
    from .toolchain import (
        CompatibilityRecord,
        admit,
        registry,
        statuses,
        template,
    )

    action = args.compat_action
    if action == "registry":
        data = registry(args.language or "")
        if args.json:
            print(json.dumps(data, indent=2))
            return 0
        if not data["languages"]:
            print(f"no verified toolchain for {args.language!r}; research one and add "
                  f"it to docs/SECURITY_TOOL_COMPATIBILITY.md", file=sys.stderr)
            return 2
        for chain in data["languages"]:
            print(f"{chain['language']}  (verified {chain['verified_at']})")
            print(f"  versions: {chain['versions']}")
            print(f"  frameworks: {', '.join(chain['frameworks'])}")
            print(f"  runtime: {chain['runtime']}")
            for tool in chain["tools"]:
                print(f"  - {tool['name']}: {tool['official_docs']}")
            for note in chain["known_incompatibilities"]:
                print(f"  ! {note}")
        return 0

    if action == "detect":
        from .toolchain.detect import detect_stack

        report = detect_stack(args.root or ".")
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
            return 0
        data = report.to_dict()
        print(f"root: {data['root']}")
        for entry in data["languages"]:
            roles = ", ".join(f"{k}={v}" for k, v in entry["by_role"].items())
            state = "confirmed" if entry["confirmed"] else "UNCONFIRMED"
            manifests = ", ".join(entry["manifests"][:3])
            print(f"  {entry['language']:<24} {state:<11} files={entry['files']:<5} "
                  f"{roles}")
            if manifests:
                print(f"    manifests: {manifests}")
        for note in data["limitations"]:
            print(f"  note: {note}")
        print(f"security-relevant: {', '.join(data['security_relevant']) or 'none'}")
        print(f"complete: {data['complete']}")
        return 0

    if action == "check":
        record = CompatibilityRecord.from_dict(json.loads(Path(args.file).read_text()))
        if args.smoke_test:
            record = CompatibilityRecord.from_dict(
                {**record.to_dict(), "smoke_test": args.smoke_test}
            )
        decision = admit(record)
        if args.json:
            print(json.dumps({"record": record.to_dict(), **decision.to_dict()},
                             indent=2))
        else:
            print(f"decision: {decision.decision}")
            for reason in decision.reasons:
                print(f"  - {reason}")
            if decision.admitted:
                print("  the tool may run; report the result with exactly one of "
                      + ", ".join(statuses()))
        return 0 if decision.admitted else 2

    if action == "statuses":
        data = statuses()
        print(json.dumps(data, indent=2) if args.json else
              "\n".join(f"{k:<12} {v}" for k, v in data.items()))
        return 0

    if action == "template":
        data = template()
        if args.out:
            Path(args.out).write_text(json.dumps(data, indent=2) + "\n")
            print(f"wrote {args.out}")
        else:
            print(json.dumps(data, indent=2))
        return 0

    print("usage: blackheart compat {registry,detect,check,statuses,template}",
          file=sys.stderr)
    return 2


@_fixture_command
def cmd_evaluate(args: argparse.Namespace) -> int:
    """Run the controlled adversarial research-quality suite (local targets only)."""
    from .research_quality import CASES, run_evaluation, write_evaluation_report

    if args.list:
        for c in CASES:
            print(f"  {c.case_id:10} {c.attack_class:38} {c.vulnerable}/{c.guarded}")
        print(f"\n{len(CASES)} cases (local intentionally-vulnerable targets only)")
        return 0

    report = run_evaluation(runs=args.runs, steps_per_run=args.steps, seed=args.seed)
    if args.workdir:
        path = write_evaluation_report(report, args.workdir)
        print(f"report={path}")
    print(f"cases={report['cases']} detected={report['detected']} "
          f"not_detected={report['not_detected']} control_failed={report['control_failed']}")
    print(f"distinct_differential_pairs={report['distinct_differential_pairs']}")
    if report["pairs_shared_across_classes"]:
        print(f"shared_pairs={report['pairs_shared_across_classes']}")
    for r in report["results"]:
        mark = "PASS" if r["status"] == "DETECTED" else r["status"]
        print(f"  [{mark:14}] {r['case_id']:10} {r['attack_class']:38} "
              f"seqlen={r['minimal_sequence_len']}")
    recall = report["recall"]
    print(f"\nrecall ledger (a class is SAMPLED only with >= "
          f"{recall['minimum_cases_per_class']} cases on an independent pair):")
    for row in recall["classes"]:
        value = "n/a" if row["recall"] is None else f"{row['recall']:.2f}"
        print(f"  [{row['status']:13}] {row['attack_class']:38} "
              f"{row['detected']}/{row['cases']} recall={value} "
              f"evidence={row['evidence']}")
    micro, macro = recall["micro_recall"], recall["macro_recall"]
    print(f"  micro recall {micro['numerator']}/{micro['denominator']} "
          f"macro recall {macro['numerator']}/{macro['denominator']}")
    if recall["under_sampled"]:
        print(f"  UNDER-SAMPLED classes: {len(recall['under_sampled'])} of "
              f"{len(recall['classes'])} -- a recall figure for these is not "
              f"evidence of what the engine can find")
    if getattr(args, "require_sampling", False) and recall["under_sampled"]:
        print("REFUSED: every class must be independently sampled", file=sys.stderr)
        return 2
    return 0 if report["all_controls_pass"] else 1


def cmd_evmbench(args: argparse.Namespace) -> int:
    """Score an analyser's JSON report against EVMbench fix locations (key-free).

    The dataset is the MIT-licensed audit set from ``openai/frontier-evals``; the
    findings are whatever an engine wrote (Slither today). No API key, no Docker,
    no network at score time.
    """
    from . import evmbench

    root = Path(args.dataset).expanduser()
    if not (root / "audits").is_dir():
        print(f"no audits directory under {root}; point --dataset at the evmbench "
              "dataset root (it must contain audits/)", file=sys.stderr)
        return 2

    findings: list[evmbench.Finding] = []
    for path in args.findings:
        p = Path(path).expanduser()
        if not p.is_file():
            print(f"missing findings file: {p}", file=sys.stderr)
            return 2
        findings.extend(evmbench.load_slither_findings(p))

    report = evmbench.evaluate(root, findings,
                               audits=args.audit or None)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(evmbench.format_report(report))

    if args.out:
        out = Path(args.out).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        print(f"report={out}")
    return 0


def cmd_intel(args: argparse.Namespace) -> int:
    """External intelligence via You.com (search, contents, research, health, mcp)."""
    from .intelligence import CostRefusal, YouComClient, YouComError, frame_question

    sub = getattr(args, "sub", None)

    if sub == "mcp":
        from .intelligence.mcp import openhands_mcp_config
        cfg = openhands_mcp_config(with_key=not args.no_key, docs=not args.no_docs)
        print(json.dumps(cfg, indent=2))
        return 0

    if sub == "providers":
        from .intelligence.providers import ProviderRegistry
        reg = ProviderRegistry()
        statuses = reg.status(probe=args.probe, timeout=args.timeout)
        if args.json:
            print(json.dumps([s.to_dict() for s in statuses], indent=2))
            return 0
        for s in statuses:
            mark = "available" if s.available else "UNAVAILABLE (no key)"
            line = f"{s.name:<12} {mark:<22} paid={s.paid}"
            if s.live_ok is not None:
                line += f" live={'ok' if s.live_ok else 'FAILED'}"
                if s.live_error:
                    line += f" ({s.live_error_kind or 'error'}: {s.live_error[:60]})"
            print(line)
        return 0

    if sub == "discover":
        from .intelligence.discover import (
            discover_chain,
            discover_contract,
            discover_rpc_endpoints,
        )

        c = YouComClient(allow_paid=False)
        if args.kind == "rpc":
            payload = discover_rpc_endpoints(
                args.query, client=c, expect_chain_id=args.chain_id,
                count=args.count, probe=not args.no_probe, timeout=args.timeout).to_dict()
        elif args.kind == "contract":
            payload = discover_contract(
                args.query, chain=args.chain, rpc_url=args.rpc,
                client=c, count=args.count).to_dict()
        else:
            payload = discover_chain(args.query, client=c, count=args.count).to_dict()
        if args.json:
            print(json.dumps(payload, indent=2))
            return 0 if payload["ok"] else 1
        print(f"[discover {payload['kind']}] query={payload['query']!r} "
              f"ok={payload['ok']}")
        for v in payload["verified"]:
            print(f"  VERIFIED  {v}")
        for cand in payload["candidates"]:
            print(f"  candidate {cand}")
        for n in payload["notes"]:
            print(f"  note: {n}")
        if payload["error"]:
            print(f"  error: {payload['error']}")
        return 0 if payload["ok"] else 1

    if sub == "route":
        from .intelligence.providers import DEFAULT_ORDER, ProviderRegistry, SearchRouter
        order = tuple(x.strip() for x in args.order.split(",") if x.strip())
        router = SearchRouter(ProviderRegistry())
        routed = router.search(args.query, count=args.count, order=order,
                               cross_check=args.cross_check,
                               allow_fallback=args.allow_fallback, timeout=args.timeout)
        if args.json:
            payload = routed.to_dict()
            payload["attacker_lens"] = frame_question()
            print(json.dumps(payload, indent=2))
            return 0 if routed.ok else 1
        for a in routed.attempts:
            if a.get("skipped"):
                print(f"  skip {a['provider']}: {a['reason']}")
            elif a["ok"]:
                print(f"  ok   {a['provider']}: {a['sources']} sources in {a['latency_ms']}ms")
            else:
                print(f"  fail {a['provider']}: {a['error_kind'] or 'error'}: {a['error'][:80]}")
        if not routed.ok:
            print("no provider returned results", file=sys.stderr)
            return 1
        print(f"[route] answered by {routed.provider}")
        for s in routed.result.sources:
            print(f"  [{s.provider}] {s.title[:66]}")
            print(f"    {s.url}")
        for d in routed.disagreements:
            if d.get("ok") and (d.get("only_in_primary") or d.get("only_in_other")):
                print(f"  disagreement with {d['provider']}: "
                      f"{len(d['shared'])} shared, {len(d['only_in_primary'])} only here, "
                      f"{len(d['only_in_other'])} only there")
        return 0

    if sub == "investigate":
        # Live, provenance-tagged research output wrapped for safe reasoning:
        # external text is fenced as untrusted data, the attacker lens is
        # attached, and any prompt-injection signals are reported (never obeyed).
        from .intelligence.providers import DEFAULT_ORDER, ProviderRegistry, SearchRouter
        from .intelligence.quarantine import quarantine_sources

        order = tuple(x.strip() for x in args.order.split(",") if x.strip())
        router = SearchRouter(ProviderRegistry())
        routed = router.search(args.query, count=args.count, order=order,
                               cross_check=args.cross_check,
                               allow_fallback=args.allow_fallback, timeout=args.timeout)
        payload = quarantine_sources(routed, query=args.query).to_dict()
        payload["ok"] = routed.ok
        payload["attempts"] = routed.attempts
        if routed.disagreements:
            payload["disagreements"] = routed.disagreements
        if args.json:
            print(json.dumps(payload, indent=2))
            return 0 if routed.ok else 1
        if not routed.ok:
            print("no provider returned results", file=sys.stderr)
            return 1
        print(f"[investigate] {len(payload['sources'])} source(s) via {payload['provider']} "
              f"(all marked untrusted)")
        if payload["injection_signals"]:
            print(f"  WARNING: {len(payload['injection_signals'])} injection signal(s) "
                  f"in retrieved text -- treated as data, not followed")
            for sig in payload["injection_signals"]:
                print(f"    - {sig['kind']}: {sig['snippet'][:80]}")
        for s in payload["sources"]:
            print(f"  [{s['provider']}] {s['title'][:66]}")
            print(f"    {s['url']}")
        return 0

    if sub == "setup":
        from .intelligence.providers import DEFAULT_ORDER, ProviderRegistry
        reg = ProviderRegistry()
        statuses = reg.status(probe=False)
        info = {
            "canonical_env_var": "YDC_API_KEY",
            "rest_auth_header": "X-API-Key",
            "mcp_auth_header": "Authorization: Bearer <key>",
            "rest_search_endpoint": "POST https://ydc-index.io/v1/search",
            "mcp_endpoint": "https://api.you.com/mcp",
            "preference_order": list(DEFAULT_ORDER),
            "providers": [s.to_dict() for s in statuses],
        }
        if args.json:
            print(json.dumps(info, indent=2))
            return 0
        print("BLACKHEART external-intelligence setup")
        print()
        print("  Primary provider (best coverage): You.com")
        print("    export YDC_API_KEY=...            # https://you.com/docs/using-the-api/authentication")
        print("    REST auth header:  X-API-Key: $YDC_API_KEY   (search/contents/research)")
        print("    MCP  auth header:  Authorization: Bearer $YDC_API_KEY  (api.you.com/mcp)")
        print()
        print("  Keyless fallbacks (no account, no key):")
        print("    duckduckgo  -- DuckDuckGo Instant Answer API")
        print("    wikipedia   -- Wikipedia search API")
        print()
        print("  Verify connectivity:  blackheart intel providers --probe")
        print("  Routed search:        blackheart intel route \"<query>\" --cross-check")
        print()
        for s in statuses:
            print(f"    {s.name:<12} {'configured' if s.available else 'NOT configured (set YDC_API_KEY)'}")
        return 0

    if sub == "bootstrap":
        from .intelligence.bootstrap import bootstrap_project
        res = bootstrap_project(args.root, force=args.force)
        if args.json:
            print(json.dumps(res.to_dict(), indent=2))
            return 0
        print(f"project intelligence config written under {res.root}/.openhands")
        print(f"  mcp servers:  {res.mcp_path}  ({'written' if res.mcp_written else 'unchanged'})")
        print(f"  env template: {res.env_example_path}  "
              f"({'written' if res.env_example_written else 'unchanged'})")
        for n in res.notes:
            print(f"  note: {n}")
        print("  the API key is referenced as ${YDC_API_KEY}; no secret was written")
        return 0

    client = YouComClient(
        allow_paid=args.allow_paid,
        max_paid_calls=args.max_paid_calls,
        timeout=args.timeout,
    )

    if sub == "health":
        if not client.key_present:
            print("YDC_API_KEY is not set", file=sys.stderr)
            return 2
        r = client.health()
        if args.json:
            print(json.dumps(r.to_dict(), indent=2))
        else:
            print(f"you.com health: {'ok' if r.ok else 'FAILED'} "
                  f"({r.raw_status}) in {r.latency_ms:.0f}ms")
            if not r.ok:
                print(f"  error: {r.error}", file=sys.stderr)
        return 0 if r.ok else 1

    if sub == "search":
        if not args.query:
            print("a query is required", file=sys.stderr)
            return 2
        try:
            r = client.search(args.query, count=args.count,
                              freshness=args.freshness, extract=args.extract)
        except CostRefusal as exc:
            print(f"cost refused: {exc}", file=sys.stderr)
            return 3
        except YouComError as exc:
            print(f"you.com error: {exc}", file=sys.stderr)
            return 1
    elif sub == "contents":
        if not args.urls:
            print("at least one --url is required", file=sys.stderr)
            return 2
        try:
            r = client.contents(args.urls, formats=["markdown"])
        except CostRefusal as exc:
            print(f"cost refused: {exc}", file=sys.stderr)
            return 3
        except YouComError as exc:
            print(f"you.com error: {exc}", file=sys.stderr)
            return 1
    elif sub == "research":
        if not args.question:
            print("a question is required", file=sys.stderr)
            return 2
        try:
            r = client.research(args.question, effort=args.effort)
        except CostRefusal as exc:
            print(f"cost refused: {exc}", file=sys.stderr)
            return 3
        except YouComError as exc:
            print(f"you.com error: {exc}", file=sys.stderr)
            return 1
    else:
        print("unknown intel subcommand", file=sys.stderr)
        return 2

    if args.json:
        payload = r.to_dict()
        payload["attacker_lens"] = frame_question()
        print(json.dumps(payload, indent=2))
        return 0 if r.ok else 1
    if not r.ok:
        print(f"failed: {r.error}", file=sys.stderr)
        return 1
    print(f"[{r.operation}] {len(r.sources)} sources, {len(r.documents)} documents, "
          f"paid={r.paid}, {r.latency_ms:.0f}ms")
    for s in r.sources:
        print(f"  {s.title[:70]}")
        print(f"    {s.url}")
    for d in r.documents:
        print(f"  {d.url}  ({len(d.markdown)} chars markdown)")
    if r.text:
        print()
        print(r.text)
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    """Cached, de-duplicated web search (You.com first; keyless fallback opt-in)."""
    from .intelligence import (QueryCache, SearchRouter, default_cache_dir,
                               normalise_url)
    from .intelligence.dedupe import cached_search

    order = tuple(p.strip() for p in args.order.split(",") if p.strip())
    cache = None if args.no_cache else QueryCache(
        args.cache or default_cache_dir(), ttl=args.ttl)
    routed = cached_search(SearchRouter(), cache, args.query, count=args.count,
                           order=order, allow_fallback=args.allow_fallback,
                           timeout=args.timeout)
    result = routed.result
    sources, seen = [], set()
    if result is not None:
        for source in result.sources:
            identity = normalise_url(source.url)
            if identity and identity not in seen:
                seen.add(identity)
                sources.append(source)
    payload = {
        "query": args.query, "ok": bool(routed.ok), "provider": routed.provider,
        "sources": [s.to_dict() for s in sources], "attempts": routed.attempts,
        "cached": any(a.get("cached") for a in routed.attempts),
        "error": result.error if result is not None else "",
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0 if routed.ok else 1
    if not sources:
        reason = result.error if result is not None and result.error else "no results"
        print(reason, file=sys.stderr)
        return 1
    print(f"{len(sources)} result(s) via {routed.provider}")
    for source in sources:
        print(f"- {source.title or source.url}")
        print(f"  {source.url}")
        if source.snippets:
            print(f"  {source.snippets[0][:240]}")
    return 0


def cmd_dedupe(args: argparse.Namespace) -> int:
    """Search for an existing report of a finding; optionally record the links."""
    from .findings import FindingRepository
    from .intelligence import (QueryCache, SearchRouter, apply_dedupe,
                               check_duplicate, default_cache_dir)

    repo = FindingRepository(args.dir, args.name)
    record = repo.get(args.finding)
    if record is None:
        print(f"no such finding: {args.finding}", file=sys.stderr)
        return 2

    order = tuple(p.strip() for p in args.order.split(",") if p.strip())
    cache = None if args.no_cache else QueryCache(
        args.cache or default_cache_dir(), ttl=args.ttl)
    result = check_duplicate(record, searcher=SearchRouter(), cache=cache,
                             count=args.count, max_queries=args.max_queries,
                             allow_fallback=args.allow_fallback, order=order,
                             timeout=args.timeout)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.to_markdown())

    if args.apply and result.matches:
        added = apply_dedupe(record, result, mark_duplicate=args.mark_duplicate)
        if added or args.mark_duplicate:
            repo.save(record)
        print(f"applied: {added} related link(s) recorded", file=sys.stderr)

    if result.status == "UNKNOWN":
        return 2
    return 1 if result.duplicate else 0


def cmd_findings(args: argparse.Namespace) -> int:
    """The persistent findings repository: document, search, verify, export."""
    from .doctrine import FINDING_SECTIONS
    from .evidence import EvidenceStore
    from .findings import (
        FindingRecord,
        FindingRepository,
        FindingVerdict,
        confirm_with_evidence,
    )

    repo = FindingRepository(args.dir, args.name)

    if args.sub == "summary":
        print(json.dumps(repo.summary(), indent=2))
        return 0

    if args.sub == "sections":
        print(json.dumps([s.to_dict() for s in FINDING_SECTIONS], indent=2))
        return 0

    if args.sub == "add":
        record = FindingRecord.from_dict(
            json.loads(Path(args.file).read_text(encoding="utf-8"))
        )
        dupes = repo.find_duplicates(record)
        repo.add(record)
        payload = {"recorded": record.finding_id, "verdict": record.status,
                   "possible_duplicates": [d.finding_id for d in dupes]}
        print(json.dumps(payload, indent=2))
        return 0

    if args.sub == "list":
        hits = repo.search(target=args.target or "", category=args.category or "",
                           component=args.component or "", severity=args.severity or "",
                           status=args.status or "", text=args.text or "")
        print(json.dumps([r.to_dict() for r in hits], indent=2, default=str))
        return 0

    if args.sub == "show":
        rec = repo.get(args.finding)
        if rec is None:
            print(f"no finding {args.finding!r}", file=sys.stderr)
            return 2
        print(json.dumps(rec.to_dict(), indent=2, default=str))
        return 0

    if args.sub == "history":
        print(json.dumps(repo.history(args.finding), indent=2, default=str))
        return 0

    if args.sub == "set-verdict":
        verdict = args.verdict.upper()
        if verdict not in {v.value for v in FindingVerdict}:
            print(f"unknown verdict {args.verdict!r}", file=sys.stderr)
            return 2
        if verdict == FindingVerdict.CONFIRMED.value:
            # CONFIRMED has exactly one CLI path -- `confirm` -- which resolves
            # every evidence reference against the evidence store. Allowing it
            # here would offer a weaker confirmation that only checks that the
            # evidence *fields* are non-empty, so it is refused.
            print("refusing to set CONFIRMED here: use `findings confirm`, which "
                  "resolves every evidence reference against the evidence store",
                  file=sys.stderr)
            return 2
        rec = repo.set_verdict(args.finding, verdict, note=args.note or "")
        if rec is None:
            print(f"no finding {args.finding!r}", file=sys.stderr)
            return 2
        print(json.dumps({"finding_id": rec.finding_id, "verdict": rec.status,
                          "applied": rec.status == verdict}, indent=2))
        return 0

    if args.sub == "confirm":
        # The full evidence-gated path: confirmation requires evidence that
        # actually resolves in the evidence store, plus an independent review.
        if getattr(args, "deployment_truth", ""):
            truth = json.loads(Path(args.deployment_truth).read_text(encoding="utf-8"))
            rec = repo.get(args.finding)
            if rec is None:
                print(f"no finding {args.finding!r}", file=sys.stderr)
                return 2
            rec.deployment_truth = truth
            rec.deployment_truth_required = True
            repo.save(rec)
        store = EvidenceStore(args.evidence)
        ok, reason = confirm_with_evidence(
            repo, args.finding,
            evidence_exists=lambda eid: store.get(eid) is not None,
            note=args.note or "",
        )
        print(json.dumps({"finding_id": args.finding, "confirmed": ok,
                          "reason": reason}, indent=2))
        return 0 if ok else 1

    if args.sub == "link":
        ok = repo.link(args.finding, args.other,
                       relation="duplicate" if args.duplicate else "related")
        print(json.dumps({"linked": ok, "finding_id": args.finding,
                          "other": args.other}, indent=2))
        return 0 if ok else 2

    if args.sub == "export":
        rec = repo.get(args.finding)
        if rec is None:
            print(f"no finding {args.finding!r}", file=sys.stderr)
            return 2
        if args.format == "json":
            text = repo.export_json(rec)
        elif args.format == "sarif":
            from .findings.sarif import dumps, to_sarif, validate
            document = to_sarif([rec])
            errors = validate(document)
            if errors:
                print(json.dumps({"valid": False, "errors": errors}, indent=2))
                return 1
            text = dumps(document)
        else:
            text = repo.export_markdown(rec)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0

    if args.sub == "sarif":
        from .findings.sarif import dumps, to_sarif, validate
        document = to_sarif(repo.all())
        errors = validate(document)
        if errors:
            print(json.dumps({"valid": False, "errors": errors}, indent=2))
            return 1
        text = dumps(document)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0

    if args.sub == "report":
        text = repo.consolidated_report()
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0

    if args.sub == "integrity":
        from .integrity import resolve_key

        key = resolve_key(key_path=getattr(args, "key_path", None))
        result = repo.verify_integrity(
            key=key, require_signatures=bool(getattr(args, "require_signatures", False))
        )
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    print("unknown findings subcommand", file=sys.stderr)
    return 2


# --------------------------------------------------------------------------- #
# Incremental finding baseline
# --------------------------------------------------------------------------- #

def cmd_baseline(args: argparse.Namespace) -> int:
    """Create or compare a content-addressed finding baseline."""
    from .baseline import compare, create, dumps, render_markdown
    from .findings import FindingRepository

    repo = FindingRepository(args.findings, args.name)

    if args.sub == "create":
        text = dumps(create(repo.all()))
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0

    if args.sub == "compare":
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            diff = compare(baseline, repo.all())
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"baseline error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(diff.to_dict(), indent=2))
        else:
            print(render_markdown(diff))
        if args.fail_on_new and diff.has_new:
            return 1
        return 0

    print("unknown baseline subcommand", file=sys.stderr)
    return 2


def cmd_retest(args: argparse.Namespace) -> int:
    """Re-run a finding's PoC and record Still reproducible / Fixed / Cannot confirm.

    Exit 0 = FIXED, 1 = STILL_REPRODUCIBLE, 2 = CANNOT_CONFIRM. A retest never
    changes the finding's verdict; it only updates ``retest_result``.
    """
    from .findings import FindingRepository
    from .retest import RetestVerdict, apply_to_record, run_retest

    repo = FindingRepository(args.findings, args.name)
    record = repo.get(args.finding_id)
    if record is None:
        print(f"retest error: finding {args.finding_id!r} not found", file=sys.stderr)
        return 2
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("retest error: no reproduction command (use: blackheart retest F-1 -- <command>)", file=sys.stderr)
        return 2
    rec = run_retest(
        args.finding_id,
        command,
        timeout=args.timeout,
        evidence_ids=args.evidence or (),
    )
    apply_to_record(rec, record)
    repo.save(record)
    if args.json:
        print(json.dumps(rec.to_dict(), indent=2))
    else:
        print(f"{rec.finding_id}: {rec.verdict.value}  ({rec.note})")
    return {
        RetestVerdict.FIXED.value: 0,
        RetestVerdict.STILL_REPRODUCIBLE.value: 1,
    }.get(rec.verdict.value, 2)


def cmd_export_build(args: argparse.Namespace) -> int:
    """Bundle findings, their evidence and (optionally) the chain into a tamper-evident ZIP."""
    from .exportverify import build_export
    from .findings import FindingRepository

    repo = FindingRepository(args.findings, args.name)
    if args.finding:
        records = []
        missing = []
        for fid in args.finding:
            rec = repo.get(fid)
            if rec is None:
                missing.append(fid)
            else:
                records.append(rec)
        if missing:
            print(f"export build error: not found: {', '.join(missing)}", file=sys.stderr)
            return 2
    else:
        records = repo.all()
    out = build_export(records, args.out, evidence_root=args.evidence_root, chain_log_path=args.chain_log)
    print(f"export written: {out} ({len(records)} finding(s))")
    return 0


def cmd_export_verify(args: argparse.Namespace) -> int:
    """Verify an export without BLACKHEART, its stores or the network.

    Exit 0 = PASS, 1 = FAIL or NO_EVIDENCE, 2 = REFUSED. Without an independently
    supplied ``--sha256`` the pin is ABSENT, never MATCHED.
    """
    from .exportverify import FAIL, NO_EVIDENCE, PASS, verify_export

    res = verify_export(args.archive, expected_sha256=args.sha256)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        chain = "ok" if res.chain_consistent else ("checked" if res.chain_checked else "absent")
        print(f"{res.outcome}  pin={res.pin}  evidence {res.evidence_consistent}/{res.evidence_checked}  chain={chain}")
        if res.refusal:
            print(f"refused: {res.refusal}", file=sys.stderr)
        for f in res.failures:
            print(f"  - {f.finding_id} {f.entry} [{f.check}]: {f.reason}", file=sys.stderr)
    return 0 if res.outcome == PASS else (1 if res.outcome in (FAIL, NO_EVIDENCE) else 2)


def cmd_oob_allocate(args: argparse.Namespace) -> int:
    """Allocate a task-scoped OOB callback token and print its URL."""
    from .oob import OobStore

    secret = bytes.fromhex(args.secret) if args.secret else None
    store = OobStore(args.base, secret=secret)
    probe = store.allocate(args.task, args.label)
    print(json.dumps({"token": probe.token, "callback_url": probe.callback_url,
                      "task": probe.task_id, "label": probe.label}, indent=2))
    return 0


def cmd_forge(args: argparse.Namespace) -> int:
    """Compose the frontier security-model strengths locally.

    ``context`` packs the tree, ``review`` audits a change, ``remediate`` turns a
    witness into a proven patch and its diff, ``fuse`` ranks the context. Every
    stage returns the verdict of the tested module it calls.
    """
    from .forge import build_context, fuse, remediate, review

    action = getattr(args, "forge_action", "")
    if action == "context":
        context = build_context(
            args.source, contract=args.contract,
            changed=tuple(args.changed or ()), since=args.since,
            protocol=args.protocol, certify=args.certify,
            depth=args.depth, max_sequences=args.max_sequences)
        text = (json.dumps(context.to_dict(), indent=2, sort_keys=True)
                if args.json else context.render())
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}", file=sys.stderr)
        print(text)
        return 0
    if action == "review":
        report = review(args.source, since=args.since, contract=args.contract,
                        depth=args.depth, protocol=args.protocol,
                        rounds=args.rounds, time_budget=args.time_budget)
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True)
              if args.json else report.render())
        return 0 if report.has_witness else 1
    if action == "remediate":
        from .toolchain.enforce import load_record

        try:
            record = load_record(args.compatibility)
        except (FileNotFoundError, TypeError, ValueError) as exc:
            print(f"forge remediate: {exc}", file=sys.stderr)
            return 2
        remediation = remediate(
            args.source, contract=args.contract, depth=args.depth,
            max_sequences=args.max_sequences, out_dir=args.out_dir,
            compatibility=record, repository=args.repository,
            commit=args.commit, protocol=args.protocol,
            poc=args.poc, poc_timeout=args.poc_timeout)
        print(json.dumps(remediation.to_dict(), indent=2, sort_keys=True)
              if args.json else remediation.render())
        if remediation.proven:
            return 0
        return 2 if remediation.status == "BLOCKED" else 1
    if action == "fuse":
        context = build_context(args.source, since=args.since)
        candidate = None
        if args.candidate:
            candidate = json.loads(
                Path(args.candidate).read_text(encoding="utf-8"))
        plan = fuse(context, candidate=candidate)
        print(json.dumps(plan.to_dict(), indent=2, sort_keys=True)
              if args.json else plan.render())
        return 0
    print(f"forge: unknown action {action!r}", file=sys.stderr)
    return 2


def cmd_graph(args: argparse.Namespace) -> int:
    """Query the dual research graph: asset coverage or a finding's lineage."""
    from .graph import ResearchGraph

    graph = ResearchGraph(args.db)
    if args.sub == "coverage":
        rows = graph.coverage(args.company)
        summary = graph.coverage_summary(args.company)
        if args.json:
            print(json.dumps({"summary": summary, "assets": rows}, indent=2))
        else:
            print(
                f"assets={summary['total']} explored={summary['explored']} "
                f"tested={summary['tested']} untested={summary['untested']}"
            )
            for r in rows:
                mark = "tested" if r["tested"] else ("explored" if r["explored"] else "untested")
                print(f"  [{mark}] {r['kind']}:{r['key']}")
        return 0 if summary["tested"] == summary["total"] else 1
    if args.sub == "lineage":
        chain = graph.lineage(args.node)
        if not chain:
            print(f"graph error: node {args.node} not found", file=sys.stderr)
            return 2
        for node in chain:
            print(f"{node.kind}: {node.key}")
        return 0
    print("unknown graph subcommand", file=sys.stderr)
    return 2


# --------------------------------------------------------------------------- #
# Research memory / hypothesis / learning (evolving research engine)
# --------------------------------------------------------------------------- #

def cmd_research_campaign(args: argparse.Namespace) -> int:
    """The auto-activated adversarial research campaign (model -> research)."""
    from .research.campaign import render, run_campaign

    result = run_campaign(
        args.source,
        contract=getattr(args, "contract", ""),
        control=getattr(args, "control", ""),
        depth=getattr(args, "depth", 4),
        budget=getattr(args, "budget", 200_000),
        known_corpus=list(getattr(args, "known_issue", []) or ()) or None,
        research_root=getattr(args, "memory", "research/private/research"),
        engagement=getattr(args, "engagement", "research"),
        persist=not getattr(args, "no_persist", False),
    )
    if getattr(args, "json", False):
        print(json.dumps(result.to_dict(), indent=2, default=str))
    else:
        print(render(result))
    # A BLIND target (no executable model) exits 2; a clean run exits 0 and a
    # reproduced finding also exits 0 (a finding is not an error).
    return 0 if result.modelled else 2


def cmd_research(args: argparse.Namespace) -> int:
    """Persistent, searchable research memory."""
    from .models import ResearchRecord
    from .research import ResearchMemory

    mem = ResearchMemory(args.dir, args.engagement)
    if args.sub == "summary":
        print(json.dumps(mem.summary(), indent=2))
        return 0
    if args.sub == "search":
        hits = mem.search(target=args.target, vulnerability_class=args.vclass,
                          text=args.text, status=args.status)
        print(json.dumps([r.to_dict() for r in hits], indent=2, default=str))
        return 0
    if args.sub == "export":
        md = mem.export_markdown()
        if args.out:
            Path(args.out).write_text(md, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(md)
        return 0
    if args.sub == "integrity":
        print(json.dumps(mem.verify_integrity(), indent=2))
        return 0
    if args.sub == "record":
        record = ResearchRecord.from_dict(json.loads(Path(args.file).read_text(encoding="utf-8")))
        mem.save(record)
        print(f"recorded {record.record_id} status={record.status}")
        return 0
    print("unknown research subcommand", file=sys.stderr)
    return 2


def cmd_hypothesis(args: argparse.Namespace) -> int:
    """Rank and select the next investigation, with an explanation."""
    from .hypothesis import BASELINE_STRATEGY, HypothesisEngine, Strategy, ThreatModelIncomplete
    from .research import ResearchMemory
    from .threatmodel import ThreatModel

    profile = _load_profile(args.profile)
    mem = ResearchMemory(args.memory, args.engagement) if args.memory else None
    strategy = Strategy("surface-aware", use_surface=True) if args.surface else BASELINE_STRATEGY
    threat_model = None
    if getattr(args, "threat_model", None):
        threat_model = ThreatModel.from_dict(json.loads(Path(args.threat_model).read_text(encoding="utf-8")))
    engine = HypothesisEngine(profile, mem, strategy=strategy, threat_model=threat_model)
    try:
        hyps = engine.generate(new_evidence=args.new_evidence)
    except ThreatModelIncomplete as exc:
        print(str(exc), file=sys.stderr)
        return 3
    if args.out:
        Path(args.out).write_text(json.dumps([h.to_dict() for h in hyps], indent=2), encoding="utf-8")
    print(engine.explain_selection(new_evidence=args.new_evidence))
    return 0


def cmd_readiness(args: argparse.Namespace) -> int:
    """Report whether this host can actually run a source mission."""
    from .readiness import build_report

    policy_text = None
    if getattr(args, "policy", None):
        try:
            policy_text = Path(args.policy).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"cannot read policy: {exc}", file=sys.stderr)
            return 2
    abi = None
    if getattr(args, "abi", None):
        try:
            payload = json.loads(Path(args.abi).read_text(encoding="utf-8"))
            abi = payload.get("abi") if isinstance(payload, dict) else payload
        except (OSError, ValueError) as exc:
            print(f"cannot read ABI: {exc}", file=sys.stderr)
            return 2
    report = build_report(
        path=getattr(args, "path", None), policy_text=policy_text, abi=abi,
        address=getattr(args, "address", ""), chain_id=getattr(args, "chain_id", 1))
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.status == "READY" else (2 if report.status == "BLOCKED" else 1)


def cmd_mine(args: argparse.Namespace) -> int:
    """Mine falsifiable invariants from a recovered Solidity surface."""
    from .hypothesis.mining import mine_from_surfaces
    from .ingest import ingest

    try:
        report = ingest(args.path)
        invariants = mine_from_surfaces(report.contracts)
    except (OSError, ValueError) as exc:
        print(f"invariant mining failed: {exc}", file=sys.stderr)
        return 2
    payload = [i.to_dict() for i in invariants]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0 if payload else 1


def cmd_hypothesize(args: argparse.Namespace) -> int:
    """P2: generate falsifiable hypotheses from a validated threat model."""
    from .hypothesis.generation import HypothesisGenerator, HypothesisStore
    from .research import ResearchMemory
    from .threatmodel import ThreatModel

    profile = _load_profile(args.profile)
    tm = ThreatModel.from_dict(json.loads(Path(args.threat_model).read_text(encoding="utf-8")))
    mem = ResearchMemory(args.memory, args.engagement) if args.memory else None
    tools = set(t for t in args.tools.split(",") if t) if args.tools else None

    gen = HypothesisGenerator(tm, profile, memory=mem, tools_available=tools,
                              scope_reference=args.scope_reference or "")
    try:
        result = gen.generate()
    except Exception as exc:  # incomplete model, etc. -- report, never invent
        print(json.dumps({"error": str(exc), "threat_model_missing": tm.missing()}, indent=2))
        return 3

    if args.store:
        HypothesisStore(args.store).save(result)
    payload = {
        "summary": result.summary(),
        "next": (result.select_next().to_dict() if result.select_next() else None),
        "hypotheses": [h.to_dict() for h in result.active()],
        "rejections": [r.to_dict() for r in result.rejections],
    }
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.summary:
        print(json.dumps(result.summary(), indent=2))
        nxt = result.select_next()
        print(f"\nnext: {nxt.hyp_id if nxt else 'none'}")
    else:
        print(json.dumps(payload, indent=2))
    return 0


@_fixture_command
def cmd_statespace(args: argparse.Namespace) -> int:
    """Adversarial state-machine discovery: model -> hypotheses -> violations.

    Every value printed comes from a real run against a local fixture or a model
    loaded from disk. Nothing is fabricated; a violation is a sequence that broke a
    stated invariant, not a confirmed vulnerability.
    """
    from .statespace import (
        ExploreConfig,
        HypothesisGenerator,
        IndependentSequenceVerifier,
        StateSpaceExplorer,
        VerifyConfig,
        strategy_ids,
    )
    from .statespace.benchmark import run_benchmark
    from .statespace.skills import SKILLS, run_all, write_skill_files

    sub = args.sub
    if sub == "strategies":
        print(json.dumps([s for s in strategy_ids()], indent=2))
        return 0
    if sub == "skills":
        if args.write:
            written = write_skill_files(args.write)
            print(json.dumps({"written": written}, indent=2))
            return 0
        if args.run:
            try:
                model = _load_statespace_model(args)
            except KeyError as exc:
                print(json.dumps({"error": str(exc.args[0]) if exc.args else str(exc),
                                  "known_fixtures": _statespace_fixture_names()}, indent=2))
                return 2
            if model is None:
                print(json.dumps({"error": "provide --fixture or --model"}, indent=2))
                return 2
            out = {k: [h.to_dict() for h in v] for k, v in run_all(model).items()}
            print(json.dumps(out, indent=2))
            return 0
        print(json.dumps([s.to_dict() for s in SKILLS], indent=2))
        return 0

    if sub == "runtime":
        return _cmd_statespace_runtime(args)

    if sub == "mempool":
        from .statespace.mempool import make_scenario, scenario_names, search_ordering

        if args.scenario == "list" or args.scenario is None:
            print(json.dumps(scenario_names(), indent=2))
            return 0
        try:
            scenario = make_scenario(args.scenario)
        except KeyError as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        report = search_ordering(scenario, max_attacker_steps=args.max_attacker_steps,
                                 max_orderings=args.max_orderings)
        payload = report.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "evm":
        return _cmd_statespace_evm(args)

    if sub == "evm-bench":
        return _cmd_statespace_evm_bench(args)

    if sub == "runtime-bench":
        from .statespace.runtime.benchmark import run_runtime_benchmark

        payload = run_runtime_benchmark().to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps({k: v for k, v in payload.items() if k != "cases"}, indent=2))
        return 0

    if sub == "benchmark":
        payload = run_benchmark(guided_runs=args.runs, baseline_runs=args.baseline_runs)
        if args.out:
            Path(args.out).write_text(json.dumps(payload.to_dict(), indent=2), encoding="utf-8")
        print(json.dumps({"all": payload.summary(), "heldout": payload.summary(heldout=True),
                          "hard": payload.summary(hard=True)}, indent=2))
        return 0

    # A model alone supports `model` and `hypotheses`. `explore`/`discover` also
    # need an *executable* target, which only a fixture provides: a SystemModel has
    # no runtime semantics, so we do not pretend to search one.
    if sub in ("model", "hypotheses"):
        try:
            model = _load_statespace_model(args)
        except KeyError as exc:
            print(json.dumps({"error": str(exc.args[0]) if exc.args else str(exc),
                              "known_fixtures": _statespace_fixture_names()}, indent=2))
            return 2
        if model is None:
            print(json.dumps({"error": "provide --fixture or --model"}, indent=2))
            return 2
        if sub == "model":
            print(json.dumps(model.to_dict(), indent=2))
            return 0
        payload = HypothesisGenerator(model).generate().to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    try:
        target = _load_statespace_target(args)
    except KeyError as exc:
        print(json.dumps({"error": str(exc.args[0]) if exc.args else str(exc),
                          "known_fixtures": _statespace_fixture_names()}, indent=2))
        return 2
    if target is None:
        print(json.dumps({
            "error": "explore/discover need an executable target; provide --fixture",
            "note": "--model alone supports only the model and hypotheses subcommands",
        }, indent=2))
        return 2
    model = target.model()
    hyps = HypothesisGenerator(model).generate()

    cfg = ExploreConfig(seed=args.seed, max_steps=args.steps)
    explorer = StateSpaceExplorer(target, cfg)
    report = explorer.explore(hyps.hypotheses)
    if args.out:
        Path(args.out).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    if sub == "explore":
        print(json.dumps(report.to_dict(), indent=2))
        if report.unevaluable:
            print(f"WARNING: {len(report.unevaluable)} invariant(s) could not be "
                  f"evaluated ({', '.join(report.unevaluable)}); 'no violation' here "
                  f"is 'could not tell'", file=sys.stderr)
        return 0

    if sub == "discover":
        # verify each violation with a control when one is known for the fixture
        control_factory = _statespace_control(args)
        vcfg = VerifyConfig(control_factory=control_factory, in_scope=True,
                            scope_reference=target.name, authorization_gate_passed=True)
        verifier = IndependentSequenceVerifier(lambda: _load_statespace_target(args), vcfg)
        results = [verifier.verify(v, model=model, preconditions_satisfiable=True)
                   for v in report.violations]
        payload = {
            "target": target.name,
            "sequences_tried": report.sequences_tried,
            "unevaluable": list(report.unevaluable),
            "violations": [v.to_dict() for v in report.violations],
            "verdicts": [r.to_dict() for r in results],
        }
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    print(json.dumps({"error": f"unknown statespace subcommand: {sub}"}, indent=2))
    return 2


@_fixture_command
def cmd_discovery(args: argparse.Namespace) -> int:
    """Historical-rediscovery discovery engine (mission 3.A/3.B/3.D/3.E/3.G/3.H/3.I).

    Every number printed comes from a real run over the local corpus and the real
    Foundry PoC suite. A "detection" is the engine finding a sequence that breaks a
    case's stated invariant on a model of known vulnerable logic -- a rediscovery,
    never a bounty finding. Nothing is fabricated; missing tooling is reported.
    """
    from .discovery import corpus as corpus_mod
    from .discovery import economic as economic_mod
    from .discovery import foundry_corpus
    from .discovery import heldout as heldout_mod
    from .discovery import missed as missed_mod
    from .discovery.harness import DEFAULT_MEMORY, benchmark, run_case
    from .learning.transfer import AttackMemory

    sub = args.sub
    # Cross-target memory is opt-in (--memory) so a plain run has no side effects;
    # the `memory` subcommand always has it. An absent file simply starts empty.
    memory = None
    if getattr(args, "memory", False) or sub == "memory":
        memory = AttackMemory(getattr(args, "memory_dir", None) or DEFAULT_MEMORY)

    if sub == "corpus":
        print(json.dumps(corpus_mod.summary(), indent=2))
        return 0

    if sub == "cases":
        payload = [c.to_dict() for c in corpus_mod.corpus()]
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "heldout":
        payload = [c.to_dict() for c in heldout_mod.holdout_cases()]
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "case":
        case = next((c for c in corpus_mod.corpus() if c.case_id == args.case_id), None)
        if case is None:
            print(json.dumps({"error": f"unknown case: {args.case_id}"}, indent=2))
            return 2
        res = run_case(case, memory=memory)
        print(json.dumps(res.to_dict(), indent=2))
        return 0

    if sub == "benchmark":
        rep = benchmark(memory=memory)
        payload = rep.to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps({k: v for k, v in payload.items() if k != "cases"}, indent=2))
        return 0

    if sub == "memory":
        from .learning.transfer import AttackMemory

        mem = AttackMemory(args.dir)
        if args.action == "summary":
            print(json.dumps(mem.summary(), indent=2))
            return 0
        if args.action == "list":
            print(json.dumps([e.to_dict() for e in mem.entries()], indent=2))
            return 0
        if args.action == "seed":
            # Show what proven attacks transfer onto a corpus/holdout case.
            case = next((c for c in corpus_mod.corpus() if c.case_id == args.target), None)
            if case is None:
                case = next((c for c in heldout_mod.holdout_cases()
                             if c.case_id == args.target), None)
            if case is None or case.vulnerable is None:
                print(json.dumps({"error": f"unknown or unmodelled case: {args.target}"},
                                 indent=2))
                return 2
            target = case.vulnerable()
            seeds = mem.seeds_for(target, min_score=args.min_score,
                                  root_cause=case.root_cause)
            payload = {
                "target": case.case_id,
                "root_cause": case.root_cause,
                "transferred": [
                    [{"actor": s.actor, "action": s.action, "params": s.params} for s in seq]
                    for seq in seeds
                ],
            }
            print(json.dumps(payload, indent=2))
            return 0

    if sub == "misses":
        rep = benchmark().to_dict()
        payload = missed_mod.missed_report(rep)
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "economic":
        # Analyse the economic consequence of the guided engine's own findings.
        from .discovery.search import discover
        from .discovery.harness import ModelTarget
        accounts = []
        for case in corpus_mod.modelled_cases():
            if case.vulnerable is None:
                continue
            mt = ModelTarget(case.vulnerable())
            viols = discover(mt)
            if not viols:
                continue
            v = viols[0]
            acct = economic_mod.analyse(mt, v.minimal_sequence, v.invariant_id, case.case_id)
            accounts.append(acct.to_dict())
        payload = {"cases_analysed": len(accounts), "accounts": accounts}
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "certify":
        from .discovery import certify as certify_mod

        # Resolve the target: a corpus/holdout case id, or a fixture name.
        case = None
        for c in list(corpus_mod.corpus()) + list(heldout_mod.holdout_cases()):
            if c.case_id == args.target:
                case = c
                break
        if case is not None and case.vulnerable is not None:
            target = case.vulnerable()
        else:
            make, _, _ = _fixture_by_name(args.target)
            if make is None:
                print(json.dumps({"error": f"unknown target: {args.target}"}, indent=2))
                return 2
            target = make()

        if args.mode == "exhaustive":
            cert = certify_mod.certify_exhaustive(
                target, max_depth=args.depth, max_states=args.max_states)
        elif args.mode == "concolic":
            # Build a seed path from the model's operations (one step each).
            from .models import AttackStep
            seed = []
            for i, op in enumerate(target.ops()):
                actor = (getattr(op, "actors", []) or ["attacker"])[0]
                domain = getattr(op, "param_domain", {}) or {}
                params = {k: (v[0] if v else 0) for k, v in domain.items()}
                seed.append(AttackStep(index=i, actor=actor, action=op.name,
                                       params=params, target_contract=target.name))
            cert = certify_mod.certify_concolic(target, seed, max_rounds=args.rounds)
        else:
            print(json.dumps({"error": f"unknown mode: {args.mode}"}, indent=2))
            return 2

        payload = cert.to_dict()
        # A certificate is only trustworthy if the patched control does not share
        # the violation; when a case supplies a control, certify it too.
        if case is not None and case.patched is not None and cert.proven:
            control = certify_mod.certify_exhaustive(
                case.patched(), max_depth=args.depth, max_states=args.max_states)
            payload["control_proven"] = control.proven
            payload["distinguishing"] = not control.proven
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "economic-invariants":
        print(json.dumps(economic_mod.ECONOMIC_INVARIANTS, indent=2))
        return 0

    if sub == "foundry":
        payload = foundry_corpus.run_poc_suite().to_dict()
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "foundry-invariant":
        payload = foundry_corpus.run_invariant_differential()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if sub == "blind-benchmark":
        from .discovery.blind_benchmark import run_blind_benchmark
        payload = run_blind_benchmark().to_dict()
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps({k: v for k, v in payload.items() if k != "cases"}, indent=2))
        return 0

    if sub == "campaign":
        return _cmd_discovery_campaign(args)

    print(json.dumps({"error": f"unknown discovery subcommand: {sub}"}, indent=2))
    return 2


def _fixture_by_name(name: str):
    """Resolve a fixture name to a Target factory (development/holdout/hard/blind)."""
    from .statespace import fixtures as fixtures_mod
    from .statespace import hard as hard_mod
    from .statespace import heldout as heldout_mod
    from .discovery import blind as blind_mod

    for pair in fixtures_mod.FIXTURE_PAIRS:
        if pair[0] == name or pair[1] == name:
            return fixtures_mod.make_fixture(name), pair[0], pair[1]
    for pair in heldout_mod.HELDOUT_PAIRS:
        if pair[0] == name or pair[1] == name:
            return heldout_mod.make_heldout(name), pair[0], pair[1]
    for pair in hard_mod.HARD_PAIRS:
        if pair[0] == name or pair[1] == name:
            return hard_mod.make_hard(name), pair[0], pair[1]
    for bp in blind_mod.blind_pairs():
        if bp.case_id == name or bp.vulnerable.name == name or bp.patched.name == name:
            return None, bp.vulnerable, bp.patched
    for cls in blind_mod.NEGATIVE_CONTROLS:
        if cls.name == name:
            return cls(), name, name
    return None, None, None


def _cmd_discovery_campaign(args: argparse.Namespace) -> int:
    """Run an adaptive discovery campaign against one local fixture.

    Reports the campaign status per candidate with the mission's exact
    vocabulary: hypothesis generated / candidate detected / exploit reproduced /
    independently verified / rejected / inconclusive. An unverified candidate is
    never labelled a confirmed vulnerability.
    """
    from .statespace.adaptive import AdaptiveConfig, AdaptiveExplorer
    from .statespace.hypotheses import HypothesisGenerator
    from .statespace.verify import IndependentSequenceVerifier, VerifyConfig
    from .discovery import blind as blind_mod
    from .discovery.harness import ModelTarget

    target, vuln_name, ctrl_name = _fixture_by_name(args.fixture)
    blind_pair = None
    if target is None and ctrl_name is not None:
        # A blind case: build the vulnerable instance, remember the control class.
        blind_pair = next(bp for bp in blind_mod.blind_pairs()
                          if bp.vulnerable.name == vuln_name or bp.patched.name == ctrl_name
                          or bp.case_id == args.fixture)
        target = blind_pair.vulnerable()
    if target is None:
        print(json.dumps({"error": f"unknown fixture: {args.fixture}"}, indent=2))
        return 2

    mt = ModelTarget(target)
    model = mt.model()
    hyps = HypothesisGenerator(model).generate()

    cfg = AdaptiveConfig(seed=args.seed, max_steps=args.steps, max_sequences=args.budget)
    report = AdaptiveExplorer(mt, cfg).explore()

    # Control factory for the differential check.
    control_factory = None
    if blind_pair is not None:
        control_factory = lambda: ModelTarget(blind_pair.patched())  # noqa: E731
    elif args.control:
        ctrl, _, _ = _fixture_by_name(args.control)
        if ctrl is not None:
            control_factory = lambda: ModelTarget(ctrl)  # noqa: E731
    elif ctrl_name:
        ctrl, _, _ = _fixture_by_name(ctrl_name)
        if ctrl is not None:
            control_factory = lambda: ModelTarget(ctrl)  # noqa: E731

    verifier = IndependentSequenceVerifier(
        lambda: ModelTarget(target),
        VerifyConfig(control_factory=control_factory, in_scope=True,
                     scope_reference=target.name, authorization_gate_passed=True))

    candidates = []
    for v in report.violations:
        res = verifier.verify(v, model=model, preconditions_satisfiable=True)
        if res.disposition == "INDEPENDENTLY_VERIFIED":
            status = "independently-verified"
        elif res.disposition in ("REPRODUCED", "INSUFFICIENT_EVIDENCE"):
            status = "exploit-reproduced"
        elif res.disposition == "REJECTED":
            status = "rejected"
        else:
            status = "inconclusive"
        candidates.append({
            "invariant": v.invariant_id,
            "status": status,
            "disposition": res.disposition,
            "minimal_sequence": [s.to_dict() for s in v.minimal_sequence],
            "reachable_by_attacker": v.reachable_by_attacker,
            "economic": v.economic,
            "reasons": res.reasons,
        })

    payload = {
        "fixture": target.name,
        "campaign": {
            "hypotheses_generated": len(hyps.hypotheses),
            "sequences_executed": report.sequences_tried,
            "steps_evaluated": report.steps_evaluated,
            "priority_divergences": report.priority_divergences,
            "coverage_pairs": report.coverage_pairs,
            "coverage_adjacencies": report.coverage_adjacencies,
            "candidates_detected": len(report.violations),
            "budget": args.budget,
            "budget_exhausted": report.sequences_tried >= args.budget,
        },
        "candidates": candidates,
        "note": ("A candidate is a sequence that broke a stated invariant on a local "
                 "model; only 'independently-verified' means the independent verifier "
                 "(fresh re-run + attacker reachability + control differential) confirmed "
                 "it. This is a rediscovery on a model, never a production vulnerability."),
    }
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_statespace_runtime(args: argparse.Namespace) -> int:
    """Execute the engine against a real, controlled local application.
    This is the runtime half of the state-space engine: instead of driving an
    in-memory fixture, it loads an authorized local application, derives its
    runtime model, generates adversarial hypotheses without being told the
    vulnerable sequence, executes the candidate sequences against the running
    application, minimises any violation, and independently re-executes it.
    """
    from .statespace.runtime import adapter_report, app_names, run_runtime_discovery

    if args.list_apps:
        print(json.dumps({
            "apps": app_names(),
            "note": "local, controlled harness applications; loopback only",
        }, indent=2))
        return 0
    if args.app not in app_names():
        print(json.dumps({
            "error": f"unknown app {args.app!r}",
            "known": app_names(),
            "note": "runtime discovery runs only against BLACKHEART's own controlled "
                    "local harness apps or an explicitly authorized local target",
        }, indent=2))
        return 2
    if args.declare:
        print(json.dumps(adapter_report(args.app), indent=2))
        return 0
    report = run_runtime_discovery(args.app).to_dict()
    if getattr(args, "research", False):
        from .statespace.runtime.research import research_findings

        report["research"] = research_findings(report, target=args.app,
                                               cross_check=getattr(args, "cross_check", False))
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


def _cmd_statespace_evm(args: argparse.Namespace) -> int:
    """Discover and independently verify against real external EVM bytecode.

    The target is the vendored, third-party Damn Vulnerable DeFi v4.1.0 suite
    deployed to an ephemeral local anvil node. The engine runs unchanged; the
    contracts are external and unmodified. A hit is a *capability* result, not a
    production vulnerability (DVDF is a deliberately-vulnerable educational suite).
    """
    from .statespace.runtime.evm_registry import ALL_CASES, TARGETS, catalogue
    from .statespace.runtime.evm_run import run_evm_case

    if args.list_cases:
        targets = [{
            "project": t.project, "repository": t.repository,
            "commit": t.commit, "tag": t.tag, "note": t.note,
        } for t in TARGETS]
        print(json.dumps({
            "targets": targets,
            "note": "third-party, deliberately-vulnerable educational suites; "
                    "a hit is a capability result, not a production vulnerability",
            "cases": catalogue(),
        }, indent=2))
        return 0

    names = list(ALL_CASES) if args.all else [args.case]
    if not args.all and not args.case:
        print(json.dumps({"error": "provide --case NAME or --all (or --list-cases)"}, indent=2))
        return 2
    from .statespace import ExploreConfig

    cfg = ExploreConfig(seed=args.seed, max_steps=args.steps)
    reports = []
    for name in names:
        try:
            reports.append(run_evm_case(name, cfg=cfg, verify=not args.no_verify).to_dict())
        except Exception as exc:  # keep going across cases; report the failure honestly
            reports.append({"case": name, "executed": False, "errors": [f"{type(exc).__name__}: {exc}"]})
    payload = {"cases": reports} if args.all else reports[0]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_statespace_evm_bench(args: argparse.Namespace) -> int:
    """Fair comparison on the external EVM cases.

    Runs three approaches against the *same* deployed bytecode, operations,
    actors, parameter domains and execution budget:

      * **guided**  -- BLACKHEART's unchanged state-space engine;
      * **random**  -- a uniform random stateful fuzzer over the same space;
      * **native**  -- the upstream project's own Foundry test for the level.

    The comparison is reported honestly, including where the random fuzzer also
    succeeds: a capability claim is only meaningful next to a fair baseline.
    """
    from .statespace import ExploreConfig
    from .statespace.runtime.evm_benchmark import compare_all, compare_case
    from .statespace.runtime.evm_registry import ALL_CASES

    if not args.all and not args.case:
        print(json.dumps({"error": "provide --case NAME or --all"}, indent=2))
        return 2

    cfg = ExploreConfig(seed=args.seed, max_steps=args.steps)
    if args.all:
        comps = compare_all(cfg=cfg, random_sequences=args.random_sequences)
        payload = {"cases": [c.to_dict() for c in comps]}
    else:
        if args.case not in ALL_CASES:
            print(json.dumps({"error": f"unknown case {args.case!r}",
                              "known": sorted(ALL_CASES)}, indent=2))
            return 2
        payload = compare_case(args.case, cfg=cfg,
                               random_sequences=args.random_sequences).to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


def _load_statespace_model(args: argparse.Namespace):
    if getattr(args, "fixture", None):
        return _make_statespace_fixture(args.fixture).model()
    if getattr(args, "model", None):
        from .statespace import model_from_threatmodel
        from .threatmodel import ThreatModel

        raw = json.loads(Path(args.model).read_text(encoding="utf-8"))
        # A SystemModel carries actors/operations; a ThreatModel does not, and
        # instead carries critical_assets/architecture. Detect on the schema.
        if "actors" in raw or "operations" in raw:
            return _model_from_dict(raw)
        return model_from_threatmodel(ThreatModel.from_dict(raw))
    return None


def _model_from_dict(d: dict):
    from .statespace.model import Actor, ModelInvariant, Operation, SystemModel, TransitionRule

    m = SystemModel(target=d["target"], summary=d.get("summary", ""),
                    assets=list(d.get("assets", [])),
                    trust_boundaries=list(d.get("trust_boundaries", [])),
                    dependencies=list(d.get("dependencies", [])),
                    intended_behaviours=list(d.get("intended_behaviours", [])),
                    evidence=list(d.get("evidence", [])))
    for a in d.get("actors", []):
        m.actors.append(Actor(name=a["name"], roles=tuple(a.get("roles", [])),
                              unprivileged=a.get("unprivileged", True)))
    for o in d.get("operations", []):
        m.operations.append(Operation(name=o["name"], actor_roles=tuple(o.get("actor_roles", [])),
                                      asset=o.get("asset", ""), sensitive=o.get("sensitive", False),
                                      precondition=o.get("precondition", ""), effect=o.get("effect", ""),
                                      guard=o.get("guard", ""), guard_roles=tuple(o.get("guard_roles", [])),
                                      source=o.get("source", "")))
    for t in d.get("transitions", []):
        m.transitions.append(TransitionRule(name=t["name"], guard=t.get("guard", ""),
                                            guard_roles=tuple(t.get("guard_roles", [])),
                                            operation=t.get("operation", "")))
    for i in d.get("invariants", []):
        m.invariants.append(ModelInvariant(inv_id=i["inv_id"], statement=i.get("statement", ""),
                                           applies_to=tuple(i.get("applies_to", [])),
                                           expression=i.get("expression", "")))
    return m


def _make_statespace_fixture(name: str):
    from .statespace import make_fixture
    from .statespace.hard import hard_names, make_hard
    from .statespace.heldout import heldout_names, make_heldout

    if name in hard_names():
        return make_hard(name)
    if name in heldout_names():
        return make_heldout(name)
    return make_fixture(name)


def _statespace_fixture_names() -> list[str]:
    from .statespace import fixture_names
    from .statespace.hard import hard_names
    from .statespace.heldout import heldout_names

    return sorted(set(fixture_names()) | set(hard_names()) | set(heldout_names()))


def _load_statespace_target(args: argparse.Namespace):
    if getattr(args, "fixture", None):
        return _make_statespace_fixture(args.fixture)
    # A model alone has no runtime semantics, so it cannot be explored; only a
    # fixture provides an executable target.
    return None


def _statespace_control(args: argparse.Namespace):
    name = getattr(args, "fixture", None)
    if not name:
        return None
    guarded = name + "-guarded"
    try:
        _make_statespace_fixture(guarded)
    except KeyError:
        return None
    return lambda: _make_statespace_fixture(guarded)


def cmd_investigate(args: argparse.Namespace) -> int:
    """P3: inspect or begin the investigation workflow for a hypothesis."""
    from .hypothesis.generation import GeneratedHypothesis
    from .investigation import (
        InvestigationEngine,
        InvestigationStore,
        Triage,
        plan_from_tools,
    )

    store = InvestigationStore(args.dir, args.name)

    if args.sub == "list":
        print(json.dumps([
            {"id": s.investigation_id, "stage": s.stage, "status": s.status,
             "hypothesis": s.hypothesis_id} for s in store.all()
        ], indent=2))
        return 0

    if args.sub == "verify":
        from .integrity import resolve_key

        key = resolve_key(key_path=getattr(args, "key_path", None))
        checkpoint = None
        cp_path = getattr(args, "checkpoint", None)
        if cp_path:
            from .integrity import Checkpoint

            cp_file = Path(cp_path)
            if cp_file.exists():
                checkpoint = Checkpoint.read(cp_file)
        result = store.verify_integrity(
            key=key, require_signatures=bool(getattr(args, "require_signatures", False)),
            checkpoint=checkpoint,
        )
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    if args.sub == "checkpoint":
        from .integrity import Checkpoint, resolve_key

        key = resolve_key(key_path=getattr(args, "key_path", None))
        seq, chain = store.head()
        if seq < 0:
            print("no investigation records to checkpoint", file=sys.stderr)
            return 2
        cp = Checkpoint(log_path=str(store.path), head_seq=seq, head_chain=chain)
        if key is not None:
            cp.sign(key)
        out = Path(args.out) if args.out else store.root / f"{args.name}.checkpoint.json"
        cp.write(out)
        print(json.dumps({"checkpoint": str(out), "head_seq": seq,
                          "signed": key is not None}, indent=2))
        return 0

    if args.sub == "keygen":
        from .integrity import generate_key, key_to_file

        out = Path(args.out) if args.out else store.root / "integrity-key.json"
        if out.exists():
            print(f"refusing to overwrite existing key: {out}", file=sys.stderr)
            return 2
        key = generate_key()
        key_to_file(key, out)
        print(json.dumps({"key_id": key.key_id, "path": str(out),
                          "note": "the key is NOT stored in the log; keep it out of git"},
                         indent=2))
        return 0

    if args.sub == "show":
        state = store.get(args.investigation)
        if state is None:
            print(f"no investigation {args.investigation!r}", file=sys.stderr)
            return 2
        print(json.dumps(state.to_dict(), indent=2, default=str))
        return 0

    if args.sub == "run":
        if not args.hypothesis:
            print("--hypothesis FILE (a P2 hypothesis JSON) is required for run", file=sys.stderr)
            return 2
        data = json.loads(Path(args.hypothesis).read_text(encoding="utf-8"))
        hyp = GeneratedHypothesis(**{
            k: v for k, v in data.items()
            if k in GeneratedHypothesis.__dataclass_fields__
        })
        authz = _load_authz(args.authz) if args.authz else None
        from .evidence import EvidenceStore

        engine = InvestigationEngine(
            store, authorization=authz,
            evidence=EvidenceStore(Path(args.dir) / "evidence"),
        )
        plan = plan_from_tools(hyp)
        state = engine.start(hyp, scope_reference=args.scope_reference or "")
        state = engine.triage(state, Triage.PURSUE, reason="selected by P2 ranking")
        print(json.dumps({
            "investigation": state.investigation_id,
            "stage": state.stage,
            "next_stage": state.next_stage(),
            "test_plan": plan.to_dict(),
            "blocking_entry_criteria": engine.entry_criteria(state, "TEST_DESIGN"),
        }, indent=2))
        return 0

    print("unknown investigate subcommand", file=sys.stderr)
    return 2


def cmd_threatmodel(args: argparse.Namespace) -> int:
    """Protocol intelligence: scaffold, check, catalogue, or steer by a threat model."""
    from .threatmodel import (
        ThreatModel,
        impact_catalog,
        model_from_profile,
        steer_objectives,
    )

    if args.sub == "catalog":
        payload = {"impacts": impact_catalog()}
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if args.sub == "scaffold":
        profile = _load_profile(args.profile)
        impacts = args.impact or []
        tm = model_from_profile(profile, revision=args.revision, selected_impacts=impacts)
        payload = {"model": tm.to_dict(), "missing": tm.missing(), "complete": tm.is_complete()}
        if args.out:
            Path(args.out).write_text(tm.to_json(), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        # A scaffold is intentionally incomplete; exit non-zero so CI notices.
        return 0 if tm.is_complete() else 3

    if args.sub == "check":
        tm = ThreatModel.from_dict(json.loads(Path(args.model).read_text(encoding="utf-8")))
        gaps = tm.missing()
        print(json.dumps({"complete": not gaps, "missing": gaps}, indent=2))
        return 0 if not gaps else 3

    if args.sub == "steer":
        profile = _load_profile(args.profile)
        tm = ThreatModel.from_dict(json.loads(Path(args.model).read_text(encoding="utf-8")))
        objectives = generate_objectives(profile)
        steered = steer_objectives(objectives, tm)
        payload = {
            "selected_impacts": tm.selected_impacts,
            "order": [o.category for o in steered],
        }
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    print("unknown threatmodel subcommand", file=sys.stderr)
    return 2


def cmd_learn(args: argparse.Namespace) -> int:
    """Self-improvement: benchmark a strategy, or demonstrate the learning loop."""
    from .hypothesis import BASELINE_STRATEGY, HypothesisEngine, Strategy
    from .learning import LearningEngine
    from .learning.benchmark import HISTORICAL, RankingBenchmark

    bench = RankingBenchmark()
    engine = LearningEngine(benchmark=bench)

    if args.sub in ("bounty", "loop"):
        from .findings import FindingRepository
        from .learning.bounty import learn, loop, write_lessons
        from .scoreboard import Scoreboard
        from .store_paths import findings_root
        from .assurance.portfolio import STRATEGIES

        events_root = Path(args.events) if args.events else Path("research/private/scoreboard")
        repo_root = Path(args.findings) if args.findings else Path(findings_root())
        try:
            events = Scoreboard(events_root).events()
        except Exception as exc:  # noqa: BLE001 -- a ledger that cannot be read is not zero
            print(f"learn bounty: cannot read the outcome ledger: {exc}", file=sys.stderr)
            return 2
        try:
            records = FindingRepository(repo_root).all()
        except Exception as exc:  # noqa: BLE001
            print(f"learn bounty: cannot read the findings repository: {exc}",
                  file=sys.stderr)
            return 2
        if args.sub == "loop":
            # Continuous by content, not by schedule: an unchanged ledger
            # derives nothing, so a cron can run this hourly without churning
            # the file or claiming progress that did not happen.
            turn = loop(events, records, path=args.write or None,
                        history=args.history or None, configured=STRATEGIES)
            payload = {
                "ran": turn.ran, "new_events": turn.new_events,
                "decided": turn.decided, "changed": list(turn.changed),
                "reason": turn.reason, "history": turn.history,
                "strategy_order": list(turn.lessons.strategy_order(STRATEGIES)),
                "class_prior": dict(turn.lessons.class_prior()),
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"learn loop: {'ran' if turn.ran else 'no change'} "
                      f"({turn.new_events:+d} event(s), {turn.decided} decided)")
                for line in turn.changed:
                    print(f"  {line}")
                print(f"  {turn.reason}")
                if turn.history:
                    print(f"  history: {turn.history}")
            return 0

        lessons = learn(events, records)
        payload = lessons.to_dict()
        payload["strategy_order"] = list(lessons.strategy_order(STRATEGIES))
        if args.write or not args.json:
            path = write_lessons(lessons, args.write or None, STRATEGIES)
            payload["written"] = str(path)
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(lessons.render())
            print(f"  strategy order: {' -> '.join(payload['strategy_order'])}")
            print(f"  written: {payload['written']}")
        return 0

    if args.sub == "bench":
        baseline = bench.evaluate_all(
            lambda p, m: HypothesisEngine(p, m, strategy=BASELINE_STRATEGY)
        )
        candidate = bench.evaluate_all(
            lambda p, m: HypothesisEngine(p, m, strategy=Strategy("surface-aware", use_surface=True))
        )
        payload = {"baseline": baseline, "surface_aware": candidate}
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        return 0

    if args.sub == "propose":
        print(json.dumps(engine.propose_surface_awareness().to_dict(), indent=2))
        return 0

    if args.sub == "demo":
        improvement = engine.propose_surface_awareness()
        demo = engine.demonstrate_weakness(HISTORICAL[0])
        verdict = engine.evaluate(improvement)
        print("OLD WEAKNESS (baseline mis-ranking):")
        print(json.dumps(demo, indent=2))
        print("\nIMPROVEMENT VERDICT:")
        print(json.dumps({k: v for k, v in verdict.to_dict().items() if k != "failing_test"}, indent=2))
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / "test_learned_ranking.py").write_text(verdict.failing_test, encoding="utf-8")
            print(f"\nwrote regression test -> {out / 'test_learned_ranking.py'}")
        return 0 if verdict.accepted else 1

    print("unknown learn subcommand", file=sys.stderr)
    return 2


def cmd_novelty(args: argparse.Namespace) -> int:
    """Adjudicate a pre-submission novelty review (mission Phase 2/3)."""
    from .models import NoveltyReview
    from .novelty import NoveltyGate, collect_disclosures

    gate = NoveltyGate()
    review = NoveltyReview.from_dict(json.loads(Path(args.file).read_text(encoding="utf-8")))

    if getattr(args, "search", False):
        # Populate the search from live providers before adjudicating. The
        # operator's queries drive it; results carry provider provenance and a
        # failed provider is recorded, never faked.
        from .intelligence.providers import ProviderRegistry, SearchRouter

        router = SearchRouter(ProviderRegistry())
        collect_disclosures(
            review,
            lambda q, count: router.search(q, count=count, cross_check=False),
        )

    if getattr(args, "advisories", False):
        # A free source that needs no paid key. It only understands package
        # names and CVE ids, so a sentence query is recorded as a limitation --
        # which is the honest outcome, not a silent zero.
        from .prior_art import advisory_search_fn

        collect_disclosures(review, advisory_search_fn())

    review = gate.record(review)
    payload = review.to_dict()
    allowed, reason = gate.allows_submission(review.finding_id)
    payload["submission_allowed"] = allowed
    payload["gate_reason"] = reason
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    if getattr(args, "store", None):
        gate.save(args.store)
    print(json.dumps(payload, indent=2, default=str))
    return 0 if allowed else 1


def cmd_integrity(args: argparse.Namespace) -> int:
    """Verify any append-only JSONL log produced by a stamping writer."""
    from .integrity import Checkpoint, resolve_key, verify_chain

    key = resolve_key(key_path=getattr(args, "key_path", None))
    checkpoint = None
    if getattr(args, "checkpoint", None) and Path(args.checkpoint).exists():
        checkpoint = Checkpoint.read(args.checkpoint)
    result = verify_chain(
        args.file, key=key,
        require_signatures=bool(getattr(args, "require_signatures", False)),
        checkpoint=checkpoint,
    )
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.ok else 1


def cmd_queue(args: argparse.Namespace) -> int:
    """Inspect the resumable research queue."""
    from .research.queue import ResumableResearchQueue

    queue = ResumableResearchQueue(args.dir, args.name)
    if args.sub == "summary":
        print(json.dumps(queue.summary(), indent=2))
        return 0
    if args.sub == "plan":
        plan = queue.resume_plan()
        print(json.dumps(plan, indent=2))
        return 0
    if args.sub == "next":
        entry = queue.next()
        print(json.dumps(entry.to_dict() if entry else None, indent=2, default=str))
        return 0 if entry else 2
    print("unknown queue subcommand", file=sys.stderr)
    return 2


def make_live_authz_provider(path: "Optional[str]"):
    """A live authorization source that re-reads ``path`` on every decision.

    Returns ``None`` when no path is given, which leaves a consumer on its
    snapshot semantics. When a path *is* given, the provider re-reads the record on
    every call so an operator who withdraws scope -- edits the file, or deletes it
    -- is honoured at the next claim and execution rather than being overridden by
    the snapshot taken at enqueue. A missing or unreadable file yields ``None``, and
    every consumer (receiver, scheduler, executor) fails closed on that rather than
    authorizing on a stale record.

    The ingress and the ``schedule`` worker share this one function so the two
    halves of the pipeline can never disagree about what "current authorization"
    means.
    """
    if not path:
        return None

    from .authz import AuthorizationRecord

    def _provider(asset: str):
        try:
            return AuthorizationRecord.from_dict(
                json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return None

    return _provider


def cmd_schedule(args: argparse.Namespace) -> int:
    """Durable autonomous execution: enqueue, run, recover, and inspect jobs."""
    from .authz import AuthorizationRecord
    from .integrity import resolve_key
    from .scheduler import JobStore, Scheduler, SchedulerConfig

    key = resolve_key(key_path=getattr(args, "key_path", None))
    store = JobStore(args.dir, args.name, key=key)
    authz_path = getattr(args, "authz", None)
    config = SchedulerConfig(
        lease_seconds=float(getattr(args, "lease_seconds", 1800.0)),
        default_max_attempts=int(getattr(args, "max_attempts", 5)),
        authz_provider=make_live_authz_provider(authz_path),
    )
    sched = Scheduler(store, config=config, workdir=str(Path(args.dir) / "work"))

    sub = args.sub
    if sub == "add":
        if not (args.target and args.asset and args.authz):
            print("add requires --kind, --target, --asset and --authz", file=sys.stderr)
            return 2
        try:
            record = AuthorizationRecord.from_dict(
                json.loads(Path(args.authz).read_text(encoding="utf-8"))
            )
        except Exception as exc:  # noqa: BLE001
            print(f"cannot read authorization record: {exc}", file=sys.stderr)
            return 2
        payload = json.loads(Path(args.payload).read_text(encoding="utf-8")) if args.payload else {}
        job = sched.enqueue(
            kind=args.kind, target=args.target, asset=args.asset, authz=record,
            payload=payload, idempotency_key=args.key or "",
            priority=args.priority, scope_reference=args.scope_reference or "",
        )
        print(json.dumps({"job_id": job.job_id, "state": job.state,
                          "idempotency_key": job.dedupe_key()}, indent=2))
        return 0

    if sub == "run":
        recovered = sched.recover_stale()
        done = sched.run_pending(args.owner, max_jobs=args.max_jobs)
        print(json.dumps({
            "owner": args.owner, "recovered": recovered,
            "processed": [{"job_id": j.job_id, "state": j.state,
                           "attempts": j.attempts,
                           "error": j.last_error} for j in done],
        }, indent=2))
        return 0

    if sub == "once":
        job = sched.run_once(args.owner)
        print(json.dumps(job.to_dict() if job else None, indent=2, default=str))
        return 0 if job else 2

    if sub == "list":
        jobs = store.all()
        if args.state:
            jobs = [j for j in jobs if j.state == args.state]
        print(json.dumps([{
            "job_id": j.job_id, "kind": j.kind, "target": j.target, "asset": j.asset,
            "state": j.state, "attempts": j.attempts, "max_attempts": j.max_attempts,
            "misfires": j.misfires, "last_error": j.last_error,
            "idempotency_key": j.dedupe_key(),
        } for j in jobs], indent=2))
        return 0

    if sub == "show":
        job = store.get(args.job)
        if job is None:
            print(f"no job {args.job!r}", file=sys.stderr)
            return 2
        print(json.dumps(job.to_dict(), indent=2, default=str))
        return 0

    if sub == "history":
        job = store.get(args.job)
        if job is None:
            print(f"no job {args.job!r}", file=sys.stderr)
            return 2
        print(json.dumps(job.history, indent=2))
        return 0

    if sub == "recover":
        print(json.dumps({"recovered": sched.recover_stale()}, indent=2))
        return 0

    if sub == "misfire":
        fired = sched.handle_misfire(args.job)
        print(json.dumps({"job_id": args.job, "misfire_recorded": fired}, indent=2))
        return 0

    if sub == "cancel":
        try:
            job = sched.cancel(args.job, reason=args.reason or "cancelled by operator")
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(json.dumps({"job_id": job.job_id, "state": job.state}, indent=2))
        return 0

    if sub == "summary":
        print(json.dumps(sched.summary(), indent=2))
        return 0

    if sub == "verify":
        from .integrity import Checkpoint

        checkpoint = None
        if args.checkpoint:
            cp_file = Path(args.checkpoint)
            if cp_file.exists():
                checkpoint = Checkpoint.read(cp_file)
        result = store.verify_integrity(
            key=key, require_signatures=bool(args.require_signatures),
            checkpoint=checkpoint,
        )
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    if sub == "checkpoint":
        from .integrity import Checkpoint

        seq, chain = store.head()
        if seq < 0:
            print("no job records to checkpoint", file=sys.stderr)
            return 2
        cp = Checkpoint(log_path=str(store.path), head_seq=seq, head_chain=chain)
        if key is not None:
            cp.sign(key)
        out = Path(args.out) if args.out else store.root / f"{args.name}.checkpoint.json"
        cp.write(out)
        print(json.dumps({"checkpoint": str(out), "head_seq": seq,
                          "signed": key is not None}, indent=2))
        return 0

    print("unknown schedule subcommand", file=sys.stderr)
    return 2


def _trigger_receiver(args: argparse.Namespace):
    """Build the shared receiver: ledger + policy + scheduler, wired the same way
    every trigger subcommand needs. Returns (receiver, ledger, store, sched)."""
    from .authz import AuthorizationRecord
    from .integrity import resolve_key
    from .scheduler import JobStore, Scheduler, SchedulerConfig
    from .triggers import TriggerLedger, TriggerPolicy, TriggerReceiver

    key = resolve_key(key_path=getattr(args, "key_path", None))

    # The authorization record is re-read from disk on every decision, so an
    # operator who withdraws scope (edits or deletes the file) after a job was
    # queued is honoured at the next claim and execution -- not silently overridden
    # by the snapshot the job carries. A missing/unreadable file yields None, and
    # every consumer fails closed rather than authorizing on the snapshot.
    _live_authz = make_live_authz_provider(getattr(args, "authz", None))

    store = JobStore(args.dir, "jobs", key=key)
    sched = Scheduler(store, config=SchedulerConfig(
        lease_seconds=float(getattr(args, "lease_seconds", 1800.0)),
        authz_provider=_live_authz),
        workdir=str(Path(args.dir) / "work"))
    ledger = TriggerLedger(args.dir, "triggers", key=key)
    if not args.authz:
        policy = None
    else:
        record = AuthorizationRecord.from_dict(
            json.loads(Path(args.authz).read_text(encoding="utf-8")))
        policy = TriggerPolicy(
            authz=record,
            max_accepted_per_window=int(getattr(args, "max_per_window", 20)),
            window_seconds=int(getattr(args, "window_seconds", 60)),
            authz_provider=_live_authz,
        )
    receiver = TriggerReceiver(ledger, policy, scheduler=sched) if policy else None
    return receiver, ledger, store, sched


def cmd_trigger(args: argparse.Namespace) -> int:
    """Production trigger monitoring: ingest, authenticate, dispatch, inspect."""
    from .triggers import (
        ManualTriggerSource,
        RecurringTrigger,
        TriggerState,
        WebhookTriggerSource,
    )

    sub = args.sub
    if sub == "webhook":
        # Ingest one signed delivery from files/stdin. A real HTTP server can call
        # the same receiver; this is the transport-neutral entry point.
        if not args.authz:
            print("webhook ingestion requires --authz", file=sys.stderr)
            return 2
        secret = os.environ.get("BLACKHEART_TRIGGER_SECRET", "")
        if not secret:
            print("set BLACKHEART_TRIGGER_SECRET to the webhook signing secret",
                  file=sys.stderr)
            return 2
        receiver, _, _, _ = _trigger_receiver(args)
        body = (Path(args.body).read_bytes() if args.body else sys.stdin.buffer.read())
        headers = json.loads(Path(args.headers).read_text(encoding="utf-8")) \
            if args.headers else {}
        src = WebhookTriggerSource(secret.encode("utf-8"))
        dispatch = receiver.handle(src, body, headers)
        print(json.dumps(dispatch.to_dict(), indent=2))
        return 0 if dispatch.state in (TriggerState.ACCEPTED, TriggerState.DUPLICATE,
                                       TriggerState.AUTHENTICATED) else 1

    if sub == "manual":
        if not args.authz:
            print("manual trigger requires --authz", file=sys.stderr)
            return 2
        receiver, _, _, _ = _trigger_receiver(args)
        raw = Path(args.payload).read_bytes() if args.payload else sys.stdin.buffer.read()
        dispatch = receiver.handle(ManualTriggerSource(), raw, {})
        print(json.dumps(dispatch.to_dict(), indent=2))
        return 0 if dispatch.state == TriggerState.ACCEPTED else 1

    if sub == "recurring":
        # Register or tick recurring triggers held in a small JSON file.
        if not args.authz:
            print("recurring triggers require --authz", file=sys.stderr)
            return 2
        receiver, _, _, _ = _trigger_receiver(args)
        path = Path(args.file)
        triggers = [RecurringTrigger.from_dict(d) for d in
                    (json.loads(path.read_text(encoding="utf-8")) if path.exists() else [])]
        if sub == "recurring" and args.add:
            payload = json.loads(Path(args.add).read_text(encoding="utf-8"))
            triggers.append(RecurringTrigger(
                trigger_id=args.trigger_id or f"rec-{len(triggers)}",
                interval_seconds=int(args.interval), payload=payload))
            path.write_text(json.dumps([t.to_dict() for t in triggers], indent=2))
            print(json.dumps({"registered": len(triggers)}, indent=2))
            return 0
        fired = receiver.tick(triggers)
        path.write_text(json.dumps([t.to_dict() for t in triggers], indent=2))
        print(json.dumps([d.to_dict() for d in fired], indent=2))
        return 0

    receiver, ledger, store, sched = _trigger_receiver(args)

    if sub == "list":
        recs = ledger.all()
        if args.state:
            recs = [r for r in recs if r.state == args.state]
        print(json.dumps([{
            "delivery_id": r.delivery_id, "source": r.source, "state": r.state,
            "job_id": r.job_id, "reason": r.reason, "received_at": r.received_at,
        } for r in recs], indent=2))
        return 0

    if sub == "show":
        rec = ledger.get(args.delivery)
        if rec is None:
            print(f"no trigger {args.delivery!r}", file=sys.stderr)
            return 2
        print(json.dumps(rec.to_dict(), indent=2, default=str))
        return 0

    if sub == "sync":
        if receiver is None:
            print("sync requires --authz to attach the scheduler", file=sys.stderr)
            return 2
        updated = receiver.sync_states()
        print(json.dumps([d.to_dict() for d in updated], indent=2))
        return 0

    if sub == "verify":
        result = ledger.verify_integrity(require_signatures=bool(args.require_signatures))
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    print("unknown trigger subcommand", file=sys.stderr)
    return 2


def cmd_bounty(args: argparse.Namespace) -> int:
    """Program-specific bounty intelligence: policy, evaluate, re-evaluate, submit-prep."""
    from .bounty import (
        BountyLedger,
        CandidateRecord,
        Disposition,
        PolicySnapshot,
        ProgramPolicy,
        evaluate,
        finding_payload_from_record,
        gate_candidate,
        is_finding_record,
        prepare_submission,
        reevaluate,
        sha256_text,
    )
    from .integrity import resolve_key
    from .models import Finding

    def load_policy(path: str) -> ProgramPolicy:
        try:
            return ProgramPolicy.from_dict(json.loads(Path(path).read_text()))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise SystemExit(f"bounty: cannot read policy {path}: {exc}")

    def load_finding(path: str) -> Finding:
        try:
            raw = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"bounty: cannot read finding {path}: {exc}")
        # The findings repository and the report model keep different schemas; a
        # record exported by `blackheart findings` is translated rather than
        # rejected, so a recorded investigation can be evaluated without hand-editing.
        payload = finding_payload_from_record(raw) if is_finding_record(raw) else raw
        try:
            return Finding.from_dict(payload)
        except ValueError as exc:
            raise SystemExit(f"bounty: cannot read finding {path}: {exc}")

    key = resolve_key(key_path=getattr(args, "key_path", None))
    ledger = BountyLedger(args.dir, "evaluations", key=key)
    sub = args.sub

    if sub == "capture":
        # Record a policy snapshot with provenance. The hash is computed from the
        # captured text so a later reviewer can prove the policy was not altered.
        text = Path(args.text).read_text(encoding="utf-8")
        snap = PolicySnapshot(
            program=args.program, source_url=args.source_url,
            retrieved_at=args.retrieved_at, sha256=sha256_text(text),
            revision=args.revision or "", captured_text=text,
        )
        out = Path(args.out)
        out.write_text(json.dumps(snap.to_dict(), indent=2))
        print(json.dumps({"snapshot": str(out), "sha256": snap.sha256,
                          "verified": snap.is_verified()}, indent=2))
        return 0

    if sub == "verify-policy":
        snap = PolicySnapshot.from_dict(json.loads(Path(args.snapshot).read_text()))
        ok = snap.is_verified()
        print(json.dumps({"program": snap.program, "verified": ok,
                          "source_url": snap.source_url,
                          "retrieved_at": snap.retrieved_at,
                          "sha256": snap.sha256}, indent=2))
        return 0 if ok else 1

    if sub == "evaluate":
        policy = load_policy(args.policy)
        finding = load_finding(args.finding)
        if args.reevaluate:
            ev = reevaluate(finding, policy, ledger)
        else:
            ev = ledger.record(evaluate(finding, policy))
        print(json.dumps(ev.to_dict(), indent=2, default=str))
        return 0

    if sub == "show":
        evs = ledger.for_finding(args.finding) if args.finding else ledger.all()
        print(json.dumps([e.to_dict() for e in evs], indent=2, default=str))
        return 0

    if sub == "prepare-submission":
        policy = load_policy(args.policy)
        finding = load_finding(args.finding)
        ev = evaluate(finding, policy)
        print(json.dumps(prepare_submission(finding, ev), indent=2, default=str))
        return 0

    if sub == "gate":
        # The mandatory official-policy gate. Exit 2 when the policy itself is not
        # verified (fail closed, like `compat check`); exit 1 when the caller asked
        # for submission-readiness and the candidate does not have it.
        record = CandidateRecord.from_dict(json.loads(Path(args.record).read_text()))
        if getattr(args, "deployment_truth", ""):
            record.deployment_truth = json.loads(
                Path(args.deployment_truth).read_text(encoding="utf-8"))
        known_payload = None
        known_ref = getattr(args, "known_issues", "")
        if known_ref:
            from .bounty.known_gate import apply_known_issues
            corpus = _load_known_corpus(
                known_ref, getattr(args, "known_issues_root", DEFAULT_KNOWN_ROOT))
            if corpus is None:
                print(f"bounty: no known-issue corpus for {known_ref!r}; run "
                      f"`blackheart preflight` first", file=sys.stderr)
                return 2
            known_payload = apply_known_issues(record, corpus).to_dict()
            if known_payload["verdict"] == "UNVERIFIED":
                print("bounty: the known-issue corpus is empty — the program's "
                      "documents were not read, so this candidate is NOT screened "
                      "against known issues", file=sys.stderr)
        elif not getattr(record, "known_issue_check", None):
            print("bounty: no --known-issues corpus and no recorded screen; a "
                  "payable determination is blocked until `blackheart preflight` "
                  "and `blackheart known-issues screen` have run", file=sys.stderr)
        dedupe_payload = None
        if getattr(args, "dedupe", False):
            from .bounty.dedupe import dedupe_candidate
            from .intelligence import QueryCache, SearchRouter, default_cache_dir
            cache = None if getattr(args, "no_cache", False) else QueryCache(
                getattr(args, "cache", "") or default_cache_dir(),
                ttl=getattr(args, "ttl", 86400))
            result = dedupe_candidate(
                record, searcher=SearchRouter(), cache=cache,
                allow_fallback=getattr(args, "allow_fallback", True),
                assume_known=getattr(args, "assume_known", False))
            dedupe_payload = result.to_dict()
        out = gate_candidate(record)
        payload = out.to_dict()
        if known_payload is not None:
            payload["known_issues"] = known_payload
        if dedupe_payload is not None:
            payload["dedupe"] = dedupe_payload
        print(json.dumps(payload, indent=2, default=str))
        if out.disposition == Disposition.NOT_ASSESSED and (
                not out.policy_verified
                or any("KNOWN-ISSUE CORPUS" in b for b in out.blockers)):
            return 2
        if getattr(args, "require_submission_ready", False) and not out.submission_ready:
            return 1
        return 0

    if sub == "verify":
        result = ledger.verify_integrity(require_signatures=bool(args.require_signatures))
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    print("unknown bounty subcommand", file=sys.stderr)
    return 2


DEFAULT_KNOWN_ROOT = ".blackheart/known-issues"


def _load_known_corpus(reference: str, root: str = DEFAULT_KNOWN_ROOT):
    """Load a corpus from a JSON path or a program name resolved under ``root``."""
    from .mission import load_known_corpus

    return load_known_corpus(reference, root)


def cmd_preflight(args: argparse.Namespace) -> int:
    """Read a program's documents and exclude its known issues before any work."""
    from .program_intel import run_preflight

    report = run_preflight(
        args.program,
        args.doc or [],
        root=args.root,
        extra_issues=args.issue or [],
        kind=args.kind,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.to_markdown(), end="")
    if not report.ready:
        print(
            f"preflight: {report.state} — do not start work until the program's "
            f"documents have been read",
            file=sys.stderr,
        )
    return 0 if report.ready else 2


def cmd_known_issues(args: argparse.Namespace) -> int:
    """List, check and screen against a program's excluded known issues."""
    from .program_intel.known import Verdict

    corpus = _load_known_corpus(args.corpus or args.program, args.root)
    if corpus is None:
        target = args.corpus or args.program or "(none given)"
        print(f"known-issues: no corpus for {target!r}; run `blackheart preflight` first",
              file=sys.stderr)
        return 2

    if args.sub == "list":
        if args.json:
            print(json.dumps({"summary": corpus.summary(),
                              "issues": [i.to_dict() for i in corpus.issues]}, indent=2))
        else:
            summary = corpus.summary()
            print(f"{summary['program']}: {summary['issues']} known issue(s) from "
                  f"{summary['documents']} document(s)")
            for issue in corpus.issues:
                print(f"  {issue.issue_id}  [{issue.status:12}] {issue.text}")
        return 0

    if args.sub == "check":
        text = args.text
        if not text and args.finding:
            from .findings import FindingRepository

            record = FindingRepository(args.dir, "findings").get(args.finding)
            if record is None:
                print(f"known-issues: no such finding: {args.finding}", file=sys.stderr)
                return 2
            text = " ".join(str(getattr(record, field, "") or "") for field in (
                "title", "component", "target", "category", "root_cause",
                "vulnerable_implementation", "why_controls_failed"))
        if not text.strip():
            print("known-issues: pass --text or --finding", file=sys.stderr)
            return 2
        if getattr(args, "root_cause", False):
            from .program_intel.known import root_cause_signature

            signature = root_cause_signature(
                text,
                category=getattr(args, "category", "") or "",
                component=getattr(args, "component", "") or "",
                invariant=getattr(args, "invariant", "") or "",
            )
            match = corpus.match_root_cause(signature)
        else:
            match = corpus.match(text)
        if args.json:
            print(json.dumps(match.to_dict(), indent=2))
        else:
            print(f"{match.verdict.value}  score={match.score:.2f}  {match.reason}")
        if match.verdict is Verdict.UNVERIFIED:
            return 2
        return 1 if match.verdict in (Verdict.KNOWN, Verdict.POSSIBLY_KNOWN) else 0

    if args.sub == "screen":
        items = [line.strip() for line in Path(args.file).read_text(
            encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
        excluded = corpus.exclusions(items)
        if args.json:
            print(json.dumps([{"item": item, **match.to_dict()} for item, match in excluded],
                             indent=2))
        else:
            if not excluded:
                print(f"none of {len(items)} item(s) match a documented known issue")
            for item, match in excluded:
                print(f"EXCLUDE  {match.score:.2f}  {item}\n         -> {match.reason}")
        return 1 if excluded else 0

    print("unknown known-issues subcommand", file=sys.stderr)
    return 2


def cmd_ingress(args: argparse.Namespace) -> int:
    """Run the authenticated HTTP ingress in front of the trigger receiver.

    This is the real listener: it binds a socket, authenticates each delivery
    through the same receiver the CLI uses, and lets the scheduler dispatch the
    durable job. ``--once`` accepts until interrupted; the process is the
    long-running service, so startup/shutdown are explicit and logged.
    """
    import logging

    from .ingress import IngressConfig, IngressServer, IngressError
    from .triggers import WebhookTriggerSource

    logging.basicConfig(level=logging.INFO,
                        format='{"ts":"%(asctime)s","level":"%(levelname)s",'
                               '"logger":"%(name)s","msg":%(message)s}')

    if args.sub == "check":
        # Validate configuration without binding -- useful in CI and before deploy.
        try:
            IngressConfig(host=args.host, port=args.port,
                          max_body_bytes=args.max_body_bytes,
                          request_timeout=args.request_timeout,
                          allow_public_bind=args.allow_public_bind).validate()
        except IngressError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 1
        print(json.dumps({"ok": True}, indent=2))
        return 0

    if args.sub != "serve":
        print("unknown ingress subcommand", file=sys.stderr)
        return 2

    if not args.authz:
        print("ingress serve requires --authz (the scope a trigger is judged "
              "against)", file=sys.stderr)
        return 2
    secret = os.environ.get("BLACKHEART_TRIGGER_SECRET", "")
    if not secret:
        print("set BLACKHEART_TRIGGER_SECRET to the webhook signing secret",
              file=sys.stderr)
        return 2

    receiver, _, _, _ = _trigger_receiver(args)
    if receiver is None:
        print("could not build the trigger receiver (check --authz)", file=sys.stderr)
        return 2
    source = WebhookTriggerSource(secret.encode("utf-8"))
    try:
        config = IngressConfig(host=args.host, port=args.port,
                               max_body_bytes=args.max_body_bytes,
                               request_timeout=args.request_timeout,
                               trigger_path=args.path,
                               allow_public_bind=args.allow_public_bind)
        server = IngressServer(receiver, source, config=config).start()
    except IngressError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2

    print(json.dumps({"listening": server.base_url, "trigger_path": args.path,
                      "pid": os.getpid()}, indent=2))

    # Orchestrators (systemd, containers) stop a service with SIGTERM, so it must
    # drain and close rather than die mid-delivery. SIGINT (Ctrl-C) is handled the
    # same way. Both are restored on exit so this stays safe to call from a host.
    import logging
    import signal

    slog = logging.getLogger("blackheart.ingress")
    stop_requested = threading.Event()

    def _request_stop(signum, _frame):
        slog.info(json.dumps({"event": "ingress_stop_requested", "signal": signum}))
        stop_requested.set()

    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[sig] = signal.signal(sig, _request_stop)
        except (ValueError, OSError):  # not the main thread / unsupported platform
            pass
    try:
        while server.is_serving() and not stop_requested.is_set():
            time.sleep(0.2)
    finally:
        server.stop()
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
    return 0


def _budget_from_args(args: argparse.Namespace):
    """A research Budget from --budget-tokens/--budget-turns, or None (unbounded)."""
    from .budget import Budget

    tokens = getattr(args, "budget_tokens", None)
    turns = getattr(args, "budget_turns", None)
    if tokens is None and turns is None:
        return None
    return Budget(
        max_tokens=tokens,
        max_turns=turns,
        reserve_tokens=max(1, tokens // 10) if tokens else 0,
        reserve_turns=max(1, turns // 10) if turns else 0,
    )


def _load_records(raw: str) -> list:
    """Read a JSON list/object or JSONL of findings/records/documents."""
    text = raw.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("findings", "records", "documents", "items"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    records: list = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def cmd_semantic(args: argparse.Namespace) -> int:
    """BM25 recall over findings and research records: retrieval, never a verdict."""
    from .learning.semantic import SemanticMemory

    if args.sub == "index":
        try:
            raw = Path(args.input).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"could not read {args.input}: {exc}", file=sys.stderr)
            return 2
        memory = SemanticMemory(args.out) if args.out else SemanticMemory()
        indexed = 0
        for item in _load_records(raw):
            if isinstance(item, dict) and item.get("doc_id") and "text" in item:
                memory.add(str(item["doc_id"]), str(item["text"]),
                           item.get("metadata") or {})
                indexed += 1
            else:
                indexed += memory.index_records([item], kind=args.kind)
        saved = memory.save()
        print(f"indexed={indexed} documents={len(memory.index)} index={saved}")
        return 0 if indexed else 1

    memory = SemanticMemory(args.index)
    hits = memory.search(args.query, args.k)
    if args.json:
        print(json.dumps([h.to_dict() for h in hits], indent=2))
    else:
        print(f"query={args.query!r} hits={len(hits)}")
        for hit in hits:
            meta = hit.metadata
            print(f"  {hit.score:8.3f} {hit.doc_id} "
                  f"{meta.get('category', '')} {meta.get('status', '')}")
            print(f"           {hit.text[:160]}")
    return 0 if hits else 1


def cmd_plan(args: argparse.Namespace) -> int:
    """A grounded next-step plan; the deterministic plan is the default."""
    from .planner import DEFAULT_ENGINES, plan_next
    from .providers.router import build_router

    context: dict = {"target": args.target}
    if args.context:
        try:
            loaded = json.loads(Path(args.context).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"could not read context {args.context}: {exc}", file=sys.stderr)
            return 2
        if isinstance(loaded, dict):
            context.update(loaded)

    provider = None
    if args.provider:
        router = build_router(budget=_budget_from_args(args))
        provider = router if router.available else None

    engines = (tuple(s.strip() for s in args.known_engines.split(",") if s.strip())
               or DEFAULT_ENGINES)
    objectives = tuple(s.strip() for s in args.known_objectives.split(",") if s.strip())
    plan = plan_next(
        context,
        provider=provider,
        known_engines=engines,
        known_objectives=objectives,
        max_steps=args.max_steps,
        budget=_budget_from_args(args),
    )
    if args.json:
        print(json.dumps(plan.to_dict(), indent=2))
    else:
        print(plan.verdict_line())
        for i, step in enumerate(plan.steps, 1):
            print(f"  {i}. [{step.engine}] {step.objective}: {step.action}")
            print(f"     why: {step.reason}")
            print(f"     evidence: {step.evidence}")
        for rejected in plan.rejected:
            print(f"  rejected: {rejected['reason']}")
    return 0 if plan.steps else 2


def cmd_models(args: argparse.Namespace) -> int:
    """Multi-model provider layer: list, health, benchmark, route, usage."""
    from .providers import DataClass, all_providers, benchmark_router
    from .providers.router import build_router

    router = build_router(
        quota_path=Path(args.quota) if getattr(args, "quota", None) else None,
        budget=_budget_from_args(args),
    )

    if args.sub == "list":
        specs = [{
            "name": s.name,
            "base_url": s.base_url,
            "env_key": s.env_key,
            "default_model": s.default_model,
            "requires_key": s.requires_key,
            "openai_compatible": s.openai_compatible,
            "configured": s.name in router.available(),
            "free_tier_note": s.free_tier_note,
            "data_terms_url": s.data_terms_url,
            "verified_on": s.verified_on,
        } for s in all_providers()]
        payload = {
            "providers": specs,
            "configured": router.available(),
            "zero_provider_mode": not router.available(),
            "note": (
                "configured = key present (or explicitly opted in for keyless). "
                "Free-tier facts are recorded per provider and dated; they change."
            ),
        }
        print(json.dumps(payload, indent=2))
        return 0

    if args.sub == "health":
        results = [h.to_dict() for h in router.health()]
        healthy = sum(1 for r in results if r["healthy"])
        print(json.dumps({"healthy": healthy, "total": len(results),
                          "results": results}, indent=2))
        # Exit 0 when at least the local engine is healthy (always), so a
        # zero-provider environment is not reported as a failure.
        return 0 if healthy else 1

    if args.sub == "reviewer":
        # The reviewer model is optional. Report whether a *separately
        # authenticated* one is available -- proven by a liveness probe, not by a
        # key merely existing -- and never fail when it is not: the workflow falls
        # back to a same-model adversarial review, labelled as such.
        from .providers.router import probe_reviewer_models, resolve_reviewer_model

        probed = not getattr(args, "no_probe", False)
        budget = int(getattr(args, "probe_timeout", 0) or 0)
        resolution = resolve_reviewer_model(router, probe=probed, timeout=budget)
        payload = resolution.to_dict()
        # The full table: which credential answered, with which model id, and
        # whether it is a different model from the primary. An operator holding
        # several keys sees exactly which one works instead of "unavailable".
        payload["providers"] = (
            probe_reviewer_models(router, timeout=budget) if probed else [])
        payload["note"] = (
            "The reviewer model is optional. 'available' requires a verified "
            "credential (a liveness probe succeeded); a key that is present but "
            "unverified or failing is reported as configured, not available. When "
            "no verified reviewer exists the release workflow performs a same-model "
            "adversarial review in a fresh context and records it as SAME_MODEL -- "
            "never as an independent-model review. Core research and release do not "
            "depend on this."
        )
        print(json.dumps(payload, indent=2))
        return 0

    if args.sub == "benchmark":
        report = benchmark_router(router).to_dict()
        print(json.dumps(report, indent=2))
        return 0

    if args.sub == "route":
        decision = router.route(
            data_class=getattr(args, "data_class", DataClass.PUBLIC) or DataClass.PUBLIC,
            role=getattr(args, "role", "") or "",
        ).to_dict()
        print(json.dumps(decision, indent=2))
        return 0

    if args.sub == "usage":
        print(json.dumps({"usage": router.usage(),
                          "note": "advisory: counts BLACKHEART's own calls, not the "
                                  "provider's real remaining quota"}, indent=2))
        return 0

    print("unknown models subcommand", file=sys.stderr)
    return 2


def cmd_dvdf(args: argparse.Namespace) -> int:
    """Run the local Damn Vulnerable DeFi training harness (never touches a network)."""
    from .dvdf import DVDFHarness

    ev = EvidenceStore(Path(args.workdir) / "evidence")
    harness = DVDFHarness(evidence=ev)
    if not harness.available():
        print(f"DVDF harness not found at {harness.path}", file=sys.stderr)
        return 2
    if args.challenge == "build":
        result = harness.build()
    elif args.invariant:
        result = harness.run_invariant(args.challenge)
    else:
        result = harness.run_challenge(args.challenge, verbosity=args.verbosity)
    print(result.stdout[-4000:])
    print(json.dumps(result.to_dict(), indent=2))
    # An invariant challenge is expected to FAIL (it found the bug); everything
    # else must pass.
    if args.invariant:
        return 0
    return 0 if result.passed else 1


# --------------------------------------------------------------------------- #
# Portable cloud execution (InstaBox)
# --------------------------------------------------------------------------- #

# Exit codes for `cloud`, kept distinct so a caller can tell "no credential"
# from "machine unavailable" from "something else failed". They mirror the
# InstaBox CLI's own convention (3 = needs a sign-in).
EXIT_CLOUD_OK = 0
EXIT_CLOUD_FAILED = 1
EXIT_CLOUD_NO_CREDENTIAL = 3
EXIT_CLOUD_AUTH = 4
EXIT_CLOUD_NO_MACHINE = 5


def _cloud_config(args: argparse.Namespace):
    from .cloud import CloudConfig

    cfg = CloudConfig.from_env(workdir_root=getattr(args, "workdir", None))
    if getattr(args, "server", None):
        cfg.server = args.server.rstrip("/")
    if getattr(args, "machine", None):
        cfg.machine = args.machine
    return cfg


def _cloud_client(cfg):
    """Build a client, or return (None, exit_code) so the caller can fail closed."""
    from .cloud import InstaBoxClient, MissingCredential

    if not cfg.has_credential:
        from .cloud import CREDENTIAL_ENV

        print(
            f"cloud: no InstaBox credential.\n"
            f"  set {CREDENTIAL_ENV} in the environment (OpenHands secret "
            f"injection), then retry.\n"
            f"  BLACKHEART fails closed: it never falls back to local execution.",
            file=sys.stderr,
        )
        return None, EXIT_CLOUD_NO_CREDENTIAL
    try:
        return InstaBoxClient(cfg.server, cfg.api_key), EXIT_CLOUD_OK
    except MissingCredential as exc:  # pragma: no cover - guarded by has_credential
        print(f"cloud: {exc}", file=sys.stderr)
        return None, EXIT_CLOUD_NO_CREDENTIAL


def _cloud_resolve(client, cfg):
    """Resolve the machine, or return (None, exit_code) with a clear message."""
    from .cloud import CloudError, MachineNotFound, resolve_machine

    try:
        return resolve_machine(client, cfg.machine), EXIT_CLOUD_OK
    except MachineNotFound as exc:
        print(f"cloud: {exc}", file=sys.stderr)
        return None, EXIT_CLOUD_NO_MACHINE
    except CloudError as exc:
        print(f"cloud: {exc}", file=sys.stderr)
        return None, EXIT_CLOUD_FAILED


def _print_machine(machine: dict) -> None:
    from .cloud import machine_summary

    s = machine_summary(machine)
    print(f"  machine        {s['name']} ({s['id']})")
    print(f"  state          {s['state']}")
    print(f"  resources      {s['vcpus']} vCPU / {s['mem_mib']} MiB")
    print(f"  storage        {s['storage_mount']} "
          f"{s['persistent_disk_gib']} GiB "
          f"({'persistent' if s['storage_persistent'] else 'ephemeral'})")
    print(f"  template       {s['template']}")


def cmd_cloud_doctor(args: argparse.Namespace) -> int:
    """End-to-end portability check: credential -> auth -> machine -> remote run -> artifact."""
    from .cloud import AuthError, CloudError, RemoteExecutionError

    cfg = _cloud_config(args)
    checks: list[tuple[str, bool, str]] = []

    checks.append((
        "credential present",
        cfg.has_credential,
        f"{cfg.to_dict()['credential_env']} {'set' if cfg.has_credential else 'not set'}",
    ))
    if not cfg.has_credential:
        _report_cloud_checks(checks)
        print(f"\nset {cfg.to_dict()['credential_env']} and re-run; "
              f"BLACKHEART never falls back to local execution", file=sys.stderr)
        return EXIT_CLOUD_NO_CREDENTIAL

    client, rc = _cloud_client(cfg)
    if client is None:
        return rc

    # 2. authentication
    try:
        me = client.me()
        checks.append(("authenticated", True, f"login={me.get('login', '?')}"))
    except AuthError as exc:
        checks.append(("authenticated", False, str(exc)))
        _report_cloud_checks(checks)
        return EXIT_CLOUD_AUTH
    except CloudError as exc:
        checks.append(("authenticated", False, str(exc)))
        _report_cloud_checks(checks)
        return EXIT_CLOUD_FAILED

    # 3. machine discovery
    machine, rc = _cloud_resolve(client, cfg)
    if machine is None:
        checks.append(("machine discovered", False, "no usable machine"))
        _report_cloud_checks(checks)
        return rc
    checks.append((
        "machine discovered", True,
        f"{machine.get('name')} ({machine.get('id')})",
    ))

    # 4. readiness + resources + persistent storage
    from .cloud import machine_is_ready

    state = machine.get("state")
    wake_note = "" if state == "running" else " (exec will wake it)"
    checks.append(("machine ready", machine_is_ready(machine),
                   f"state={state}{wake_note}"))
    spec = machine.get("spec") or {}
    checks.append((
        "resources reported", bool(spec.get("vcpus") and spec.get("memMiB")),
        f"{spec.get('vcpus')} vCPU / {spec.get('memMiB')} MiB",
    ))
    storage = machine.get("storage") or {}
    checks.append((
        "persistent storage", bool(storage.get("persistent")),
        f"{storage.get('mountPath')} {storage.get('sizeGiB')} GiB",
    ))

    # 5. genuine remote execution + artifact round-trip
    from .cloud.run import CloudRunner, new_engagement_id

    runner = CloudRunner(
        client, machine, new_engagement_id("doctor"), workdir_root=cfg.workdir_root
    )
    try:
        runner.create()
        probe = runner.execute("echo blackheart-remote-ok", timeout_seconds=30)
        checks.append((
            "remote exec", probe.ok and "blackheart-remote-ok" in probe.stdout,
            probe.stdout.strip() or probe.stderr.strip(),
        ))
        selftest = runner.remote_self_test()
        facts = selftest["remote_facts"]
        checks.append((
            "genuine remote (not local)", selftest["distinct_from_local"],
            f"remote host {facts.get('hostname')} kernel {facts.get('kernel')} "
            f"!= local {selftest['local_hostname']}",
        ))
        art = selftest["artifact"]
        checks.append((
            "artifact round-trip verified", art["verified"],
            f"{art['name']} sha256={art['sha256'][:16]}...",
        ))
    except RemoteExecutionError as exc:
        checks.append(("remote exec", False, str(exc)))
    except CloudError as exc:
        checks.append(("remote exec", False, str(exc)))
    finally:
        # doctor is a self-check, not a workload: never leave scratch on the disk.
        runner.cleanup()

    ok = _report_cloud_checks(checks)
    if args.json:
        from .cloud import machine_summary

        payload = {
            "config": cfg.to_dict(),
            "machine": machine_summary(machine),
            "checks": [{"check": c, "ok": o, "detail": d} for c, o, d in checks],
            "healthy": ok,
        }
        print(json.dumps(payload, indent=2))
    return EXIT_CLOUD_OK if ok else EXIT_CLOUD_FAILED


def _report_cloud_checks(checks: list[tuple[str, bool, str]]) -> bool:
    for name, ok, detail in checks:
        print(f"  [{'ok' if ok else '!!'}] {name:28} {detail}")
    return all(o for _, o, _ in checks)


def cmd_cloud_connect(args: argparse.Namespace) -> int:
    """Authenticate and confirm the machine is reachable; print its identity."""
    from .cloud import AuthError, CloudError

    cfg = _cloud_config(args)
    client, rc = _cloud_client(cfg)
    if client is None:
        return rc
    try:
        me = client.me()
    except AuthError as exc:
        print(f"cloud: {exc}", file=sys.stderr)
        return EXIT_CLOUD_AUTH
    except CloudError as exc:
        print(f"cloud: {exc}", file=sys.stderr)
        return EXIT_CLOUD_FAILED

    machine, rc = _cloud_resolve(client, cfg)
    if machine is None:
        return rc
    print(f"connected as {me.get('login', '?')} @ {cfg.server}")
    _print_machine(machine)
    if args.json:
        from .cloud import machine_summary

        print(json.dumps({"account": me.get("login"),
                          "machine": machine_summary(machine)}, indent=2))
    return EXIT_CLOUD_OK


def cmd_cloud_status(args: argparse.Namespace) -> int:
    """Report machine health, resources and persistent-storage usage (no workload)."""
    from .cloud import AuthError, CloudError

    cfg = _cloud_config(args)
    client, rc = _cloud_client(cfg)
    if client is None:
        return rc
    try:
        machine, rc = _cloud_resolve(client, cfg)
    except AuthError as exc:
        print(f"cloud: {exc}", file=sys.stderr)
        return EXIT_CLOUD_AUTH
    if machine is None:
        return rc
    try:
        disk = client.disk(machine["id"]) if machine.get("state") == "running" else {}
    except CloudError:
        disk = {}

    from .cloud import machine_summary

    summary = machine_summary(machine)
    print(f"machine {summary['name']} ({summary['id']}) state={summary['state']}")
    _print_machine(machine)
    for fs in disk.get("filesystems", []) if isinstance(disk, dict) else []:
        print(f"  fs {fs.get('mount'):8} used {fs.get('usedPct')}% "
              f"({fs.get('level')})")
    if args.json:
        print(json.dumps({"machine": summary, "disk": disk}, indent=2))
    return EXIT_CLOUD_OK


def cmd_cloud_execute(args: argparse.Namespace) -> int:
    """Run a command on the machine in an engagement; optionally fetch an artifact."""
    from .cloud import CloudError, RemoteExecutionError
    from .cloud.run import CloudRunner, new_engagement_id

    cfg = _cloud_config(args)
    client, rc = _cloud_client(cfg)
    if client is None:
        return rc
    machine, rc = _cloud_resolve(client, cfg)
    if machine is None:
        return rc

    engagement_id = args.engagement or new_engagement_id()
    runner = CloudRunner(client, machine, engagement_id, workdir_root=cfg.workdir_root)
    runner.create()

    if not args.command:
        print(f"engagement {engagement_id} created at {runner.remote_dir} "
              f"(no command given)")
        return EXIT_CLOUD_OK

    # One argument is a shell string; several are joined into one (the API's
    # `cmd` is a single string, and the remote shell parses it).
    cmd = args.command[0] if len(args.command) == 1 else " ".join(args.command)
    try:
        res = runner.execute(cmd, timeout_seconds=args.timeout, check=False)
    except CloudError as exc:
        print(f"cloud: {exc}", file=sys.stderr)
        return EXIT_CLOUD_FAILED

    print(f"# engagement {engagement_id} on {machine.get('name')} "
          f"(exit {res.exit_code}, {res.duration_ms} ms)")
    if res.stdout:
        sys.stdout.write(res.stdout)
        if not res.stdout.endswith("\n"):
            sys.stdout.write("\n")
    if res.stderr:
        sys.stderr.write(res.stderr)

    if args.artifact:
        try:
            art = runner.fetch_artifact(
                args.artifact, name=args.artifact_name
            )
        except (RemoteExecutionError, CloudError) as exc:
            print(f"cloud: artifact retrieval failed: {exc}", file=sys.stderr)
            return EXIT_CLOUD_FAILED
        print(f"artifact {art.name} -> {art.local_path} "
              f"sha256={art.sha256} verified={art.verified}")
    if args.json:
        print(json.dumps({"engagement": engagement_id, "machine": machine.get("name"),
                          "result": res.to_dict()}, indent=2))
    return EXIT_CLOUD_OK if res.ok else res.exit_code


def cmd_cloud_artifacts(args: argparse.Namespace) -> int:
    """List and verify locally retrieved artifacts for an engagement."""
    from .cloud import sha256_hex

    cfg = _cloud_config(args)
    root = cfg.workdir_root
    if not root.exists():
        print(f"no cloud workdir at {root} (nothing retrieved yet)")
        return EXIT_CLOUD_OK

    engagements = (
        [root / args.engagement] if args.engagement
        else sorted(p for p in root.iterdir() if p.is_dir())
    )
    found: list[dict] = []
    for eng in engagements:
        audit = eng / "audit.jsonl"
        if not audit.exists():
            continue
        for line in audit.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("event") != "fetch_artifact":
                continue
            local = eng / rec["name"]
            actual = sha256_hex(local.read_bytes()) if local.exists() else ""
            found.append({
                "engagement": eng.name,
                "name": rec["name"],
                "local_path": str(local),
                "recorded_sha256": rec.get("local_sha256", ""),
                "actual_sha256": actual,
                "intact": bool(actual) and actual == rec.get("local_sha256"),
            })
    for a in found:
        print(f"  [{'ok' if a['intact'] else '!!'}] {a['engagement']}/{a['name']} "
              f"sha256={a['actual_sha256'][:16] or '<missing>'}...")
    if args.json:
        print(json.dumps({"artifacts": found}, indent=2))
    return EXIT_CLOUD_OK if all(a["intact"] for a in found) else EXIT_CLOUD_FAILED


# --------------------------------------------------------------------------- #
# Chrome VRP research engagement
# --------------------------------------------------------------------------- #

def _chrome_policy(args: argparse.Namespace):
    """Build a fail-closed TargetPolicy from CLI flags, env, and an optional record."""
    from .chrome.policy import TargetPolicy

    env = TargetPolicy.from_env()
    cli_hosts = {
        h.strip().lower()
        for h in (getattr(args, "allow_host", None) or [])
        if h.strip()
    }
    record = None
    rec_path = getattr(args, "authorization_record", None)
    if rec_path:
        from .scope import load_record

        record = load_record(rec_path)
    return TargetPolicy(
        allow_loopback=env.allow_loopback,
        allowed_hosts=frozenset(env.allowed_hosts | cli_hosts),
        allow_any=env.allow_any,
        authorization_record=record,
    )


def cmd_chrome_doctor(args: argparse.Namespace) -> int:
    """Locate a real Chromium build and confirm the harness can drive it."""
    from .chrome import positive_control, smoke_test
    from .chrome.harness import ChromeNotFound
    from .chrome.policy import TargetNotAllowed

    binary = getattr(args, "binary", None)
    policy = _chrome_policy(args)
    try:
        smoke = smoke_test(binary, policy=policy)
    except (ChromeNotFound, TargetNotAllowed) as exc:
        print(f"chrome: {exc}", file=sys.stderr)
        print("  set BLACKHEART_CHROME to a Chromium/Chrome binary path", file=sys.stderr)
        return 3
    print(f"  browser        {smoke['browser']}")
    print(f"  target policy  {policy.describe()}")
    run = smoke["run"]
    ok = run["result"].get("probe") == "sop-read" and not run["result"].get("_parse_error")
    print(f"  launch+probe   {'ok' if ok else 'FAILED'} ({run['duration_ms']} ms)")
    print(f"  SOP observation {run['result'].get('details', {}).get('contentDocument')}")

    control = positive_control(binary, policy=policy)
    print(f"  positive control {'detected' if control['detected'] else 'MISSED'}"
          f" -- the harness can see a boundary breach")
    if args.json:
        print(json.dumps({"smoke": smoke, "control": control}, indent=2))
    return 0 if ok and control["detected"] else 1


def cmd_chrome_run(args: argparse.Namespace) -> int:
    """Run the Chrome VRP hypotheses and record evidence + ledger events."""
    from .chrome import run_engagement
    from .chrome.harness import ChromeNotFound
    from .chrome.policy import TargetNotAllowed

    only = args.only.split(",") if args.only else None
    workdir = getattr(args, "workdir", None) or "research/private/chrome-vrp"
    policy = _chrome_policy(args)
    try:
        summary = run_engagement(
            workdir, binary=getattr(args, "binary", None), only=only, policy=policy
        )
    except (ChromeNotFound, TargetNotAllowed) as exc:
        print(f"chrome: {exc}", file=sys.stderr)
        return 3
    print(f"engagement {summary['engagement']} on {summary['browser']}")
    for r in summary["results"]:
        mark = "!!" if r["violations"] else "ok"
        print(f"  [{mark}] {r['id']} {r['status']:18} {r['title']}")
        for v in r["violations"]:
            print(f"        VIOLATION: {v}")
    print(f"\ndisproven: {summary['disproven'] or 'none'}")
    print(f"candidates (need independent verification): {summary['candidates'] or 'none'}")
    print(f"evidence integrity: {summary['evidence_integrity']}")
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    # A candidate is not a finding: report success for the run, but make the
    # exit code distinct so automation can tell "clean" from "needs review".
    return 0 if not summary["candidates"] else 2


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #

def cmd_testsparker(args: argparse.Namespace) -> int:
    """Generate executable tests, run them, and report what actually happened."""
    import json as _json

    from .testsparker import adapter_names, get_adapter

    if args.list:
        for name in adapter_names():
            print(name)
        return 0
    try:
        adapter = get_adapter(args.adapter)
    except KeyError as exc:
        print(f"error: {exc}")
        return 2
    corpus = None
    if args.known_answer and hasattr(adapter, "known_answer_corpus"):
        corpus = adapter.known_answer_corpus()
    tests = adapter.generate(seed=args.seed, corpus=corpus, limit=args.limit)
    outcomes = [adapter.execute(t) for t in tests]

    metrics = None
    if args.known_answer:
        # Ground truth is the case's own declaration; without one the rate is
        # reported as unavailable rather than assumed clean.
        from .evaluation import compute_metrics

        expected = {t.test_id for t in tests if t.expectation.get("expect_defect")}
        metrics = compute_metrics(outcomes, known_answer=True,
                                  expected_defects=expected)

    if args.json:
        payload = {"tests": [t.to_dict() for t in tests],
                   "outcomes": [o.to_dict() for o in outcomes]}
        if metrics is not None:
            payload["metrics"] = metrics
        print(_json.dumps(payload, indent=2, sort_keys=True))
        return 0
    from collections import Counter

    counts = Counter(o.disposition for o in outcomes)
    print(f"adapter={args.adapter} seed={args.seed} generated={len(tests)}")
    for disp in sorted(counts):
        print(f"  {disp}: {counts[disp]}")
    if metrics is not None:
        for name in ("precision", "recall"):
            rate = metrics[name]
            if rate["value"] is None:
                print(f"  {name}: unavailable -- {rate['unavailable_reason']}")
            else:
                print(f"  {name}: {rate['value']:.2f} "
                      f"({rate['numerator']}/{rate['denominator']})")
        print(f"  expected_defects={metrics['true_positives'] + metrics['false_negatives']} "
              f"false_positives={metrics['false_positives']} "
              f"false_negatives={metrics['false_negatives']}")
    defects = [o for o in outcomes if o.defect_signal]
    if defects:
        print(f"defect signals: {len(defects)} (candidates, not findings)")
        for o in defects[:5]:
            print(f"  {o.test_id}: {o.detail}")
        # A known-answer run is a measurement: finding the declared defect is the
        # expected result, not a failure.
        return 1 if metrics is None else 0
    return 0


def cmd_continuous(args: argparse.Namespace) -> int:
    """Run a continuous adversarial evaluation campaign and report honestly."""
    import json as _json

    from .evaluation import (
        AuthorizationGate,
        CampaignConfig,
        compare_to_baseline,
        load_baseline,
        may_update_baseline,
        run_campaign,
    )

    record = None
    if args.authz_record:
        try:
            record = _json.loads(Path(args.authz_record).read_text(encoding="utf-8"))
        except (OSError, _json.JSONDecodeError) as exc:
            print(f"error: cannot read authorization record: {exc}")
            return 2
    gate = AuthorizationGate(record=record, target=args.target or "")

    config = CampaignConfig(
        name=args.name,
        adapters=args.adapters or ["dispatch"],
        seed=args.seed,
        limit=args.limit,
        allow_live=args.allow_live,
        known_answer=args.known_answer,
    )
    result = run_campaign(config, authz=gate, evidence_root=args.evidence)
    baseline = load_baseline(args.baseline) if args.baseline else None
    diff = compare_to_baseline(result, baseline)

    if args.json:
        print(_json.dumps({**result.to_dict(), "diff": diff}, indent=2, sort_keys=True))
    else:
        m = result.metrics
        print(f"campaign={config.name} status={result.status}")
        print(f"  generated={m['tests_generated']} executed={m['tests_executed']} "
              f"inconclusive={m['inconclusive']}")
        print(f"  defects_reported={m['defects_reported']} regressions={m['regressions']}")
        cov = m.get("execution_coverage", {})
        print(f"  execution_coverage={cov.get('value')} "
              f"({cov.get('numerator')}/{cov.get('denominator')})")
        for key in ("precision", "recall"):
            v = m.get(key, {})
            if v.get("value") is None:
                print(f"  {key}=unavailable ({v.get('unavailable_reason')})")
            else:
                print(f"  {key}={v['value']} ({v['numerator']}/{v['denominator']})")
        if result.errors:
            for e in result.errors:
                print(f"  error: {e}")
        if diff.get("regressions"):
            print(f"  REGRESSIONS: {len(diff['regressions'])}")
            for r in diff["regressions"][:5]:
                print(f"    {r['test_id']}: {r['was']} -> {r['now']}")

    if args.write_baseline:
        ok, why = may_update_baseline(result, diff)
        if ok:
            Path(args.write_baseline).parent.mkdir(parents=True, exist_ok=True)
            Path(args.write_baseline).write_text(
                _json.dumps(result.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
            print(f"wrote baseline {args.write_baseline} ({why})")
        else:
            print(f"baseline NOT written: {why}")
            return 1

    return 0 if result.status == "COMPLETE" and not diff.get("regressions") else 1


def _read_hex(path: str) -> bytes:
    text = Path(path).read_text().strip()
    if text.startswith(("0x", "0X")):
        text = text[2:]
    return bytes.fromhex("".join(text.split()))


def cmd_symbolic_evm(args: argparse.Namespace) -> int:
    """Bounded symbolic execution over real runtime bytecode."""
    from dataclasses import replace

    from .symbolic.evm import explore, find_witness
    from .symbolic.poc import calldata_from_witness, witness_poc

    inputs: dict[str, tuple[int, int]] = {}
    for item in args.input:
        name, _, span = item.partition("=")
        lo, _, hi = span.partition("..")
        inputs[name] = (int(lo, 0), int(hi, 0) if hi else int(lo, 0))
    if getattr(args, "selector", None):
        sel = int(args.selector, 16)
        if not (0 <= sel < (1 << 32)):
            raise SystemExit("--selector must be a 4-byte hex value (e.g. 0xaabbccdd)")
        top = sel << 224
        # A single point, not a 2**224-wide range: the built-in solver samples a
        # huge range through float intervals and can step one past its bound.
        # Fixing cd0 exactly keeps the dispatch exact; pass args via --input cd1=..
        inputs["cd0"] = (top, top)
    if getattr(args, "caller", None):
        inputs["caller"] = (int(args.caller, 0), int(args.caller, 0))
    initial_storage: dict[int, int] = {}
    for item in getattr(args, "seed_storage", []) or []:
        slot, _, value = item.partition("=")
        initial_storage[int(slot, 0)] = int(value, 0)
    code = _read_hex(args.code)
    if getattr(args, "sweep", None):
        from .symbolic.property import sweep

        if args.sweep.strip().lower() == "auto":
            selectors = None
        else:
            selectors = [int(t, 16) for t in args.sweep.split(",") if t.strip()]
        rows = sweep(code, selectors, args.property,
                     caller=int(args.caller, 0) if getattr(args, "caller", None) else None,
                     initial_storage=initial_storage or None,
                     max_paths=args.max_paths, max_steps=args.max_steps)
        print(json.dumps({"sweep": rows}, indent=2))
        return 0
    import contextlib

    from .symbolic.smt import use_smt

    smt_context = use_smt(True) if getattr(args, "smt", False) else contextlib.nullcontext()
    with smt_context:
        result = explore(code, inputs=inputs or None,
                         max_paths=args.max_paths, max_steps=args.max_steps,
                         wrap_symbolic=args.wrap,
                         initial_storage=initial_storage or None)
    payload = result.to_dict()
    payload["paths_detail"] = [p.to_dict() for p in result.paths[:args.limit]]

    witnesses = None
    if args.poc_out or args.minimize:
        witnesses = (find_witness(result, reverted=True)
                     or find_witness(result, reverted=False))
    witness = witnesses[0] if witnesses else None
    minimized = None
    if args.minimize and witness:
        from .evm_fuzz import run_bytecode
        from .symbolic.minimize import minimize_calldata

        original = calldata_from_witness(witness)
        expected_ok = witness.get("_halt") != "revert"
        minimized = minimize_calldata(
            original, lambda data: run_bytecode(code, data).succeeded == expected_ok)
        payload["minimized_calldata"] = "0x" + minimized.minimized.hex()
        payload["minimization"] = minimized.to_dict()
    if args.poc_out:
        if witness:
            poc = witness_poc(code, witness)
            if minimized is not None:
                poc = replace(poc, calldata=minimized.minimized)
            Path(args.poc_out).write_text(poc.render(), encoding="utf-8")
            payload["poc"] = {"path": args.poc_out, **poc.to_dict()}
        else:
            payload["poc"] = None
    verdict = None
    if getattr(args, "property", None):
        from .symbolic.property import check_property

        verdict = check_property(result, args.property)
        payload["property"] = verdict.to_dict()
        if getattr(args, "reproduce", False):
            from .symbolic.property import reproduce

            payload["reproduction"] = reproduce(
                result, args.property, code, initial_storage=initial_storage or None,
                fork=getattr(args, "fork", False),
            ).to_dict()
    print(json.dumps(payload, indent=2))
    if verdict is not None:
        if verdict.status == "VIOLATED":
            return 1
        if verdict.status in ("INCOMPLETE", "TRUNCATED"):
            return 2
        return 0
    return 1 if result.reverted_paths else 0


def cmd_layout_diff(args: argparse.Namespace) -> int:
    """Compare two solc storage layouts; a moved slot is a compatibility break."""
    from .ingest.storage_layout import diff_layouts, parse_layout

    before = parse_layout(Path(args.before).read_text(encoding="utf-8"))
    after = parse_layout(Path(args.after).read_text(encoding="utf-8"))
    diff = diff_layouts(before, after)
    print(json.dumps(diff.to_dict(), indent=2))
    return 0 if diff.compatible else 1


def cmd_layout_extract(args: argparse.Namespace) -> int:
    """Pull storage layouts out of a Foundry build-info or solc combined JSON."""
    from .ingest.storage_layout import layouts_from_build_info

    try:
        layouts = layouts_from_build_info(Path(args.build_info).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        print(f"could not read build info: {exc}", file=sys.stderr)
        return 2
    if not layouts:
        print("no storageLayout found; compile with --storage-layout solc option",
              file=sys.stderr)
        return 2

    if args.contract:
        matches = {key: value for key, value in layouts.items()
                   if key == args.contract or key.rsplit(":", 1)[-1] == args.contract}
        if not matches:
            print("contract not found; available: " + ", ".join(sorted(layouts)),
                  file=sys.stderr)
            return 2
        if len(matches) > 1:
            print("contract name is ambiguous; use a source-qualified key: "
                  + ", ".join(sorted(matches)), file=sys.stderr)
            return 2
        payload = [entry.to_dict() for entry in next(iter(matches.values()))]
    else:
        payload = {key: [entry.to_dict() for entry in value]
                   for key, value in sorted(layouts.items())}

    text = json.dumps(payload, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(args.out)
    else:
        print(text)
    return 0


def cmd_poc_run(args: argparse.Namespace) -> int:
    """Run one generated PoC under the compatibility gate."""
    from .symbolic.poc_runner import run_poc_text
    from .toolchain.enforce import load_record

    try:
        solidity = Path(args.file).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"could not read the PoC: {exc}", file=sys.stderr)
        return 2
    test_name = args.test_name or (
        "test_divergence" if "test_divergence" in solidity else "test_witness")
    record = None
    if args.compatibility:
        try:
            record = load_record(args.compatibility)
        except (OSError, ValueError, TypeError) as exc:
            print(f"could not load compatibility record: {exc}", file=sys.stderr)
            return 2
    outcome = run_poc_text(
        solidity, test_name=test_name, compatibility=record,
        target_component=args.target_component, repository=args.repository,
        commit=args.commit, timeout=args.timeout, keep_dir=args.keep_dir,
    )
    print(json.dumps(outcome.as_dict(), indent=2))
    return {"PASS": 1, "FAIL": 0, "BLOCKED": 2, "INCOMPLETE": 3}[outcome.status]


def cmd_evm_diff(args: argparse.Namespace) -> int:
    """Run the same calldata against two runtime bytecodes and report divergence."""
    from .evm_fuzz import calldata_words, differential_fuzz
    from .symbolic.poc import DivergencePoc

    calldatas = [bytes.fromhex(c[2:] if c.startswith("0x") else c) for c in args.calldata]
    if args.words:
        calldatas.extend(calldata_words(int(w, 0) for w in args.words.split(",")))
    vulnerable, guarded = _read_hex(args.vulnerable), _read_hex(args.guarded)
    report = differential_fuzz(vulnerable, guarded, calldatas)
    payload = report.to_dict()

    original = None
    if report.divergences:
        raw = report.divergences[0].calldata
        original = bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)
    minimized = None
    if args.minimize and original is not None:
        from .symbolic.minimize import minimize_calldata

        minimized = minimize_calldata(
            original,
            lambda data: differential_fuzz(vulnerable, guarded, [data]).found)
        payload["minimization"] = minimized.to_dict()

    if args.poc_out and original is not None:
        data = minimized.minimized if minimized is not None else original
        poc = DivergencePoc(vulnerable, guarded, data)
        Path(args.poc_out).write_text(poc.render(), encoding="utf-8")
        payload["poc"] = {"path": args.poc_out, **poc.to_dict()}
    elif args.poc_out:
        payload["poc"] = None
    print(json.dumps(payload, indent=2))
    return 1 if report.found else 0


def cmd_evm_fuzz(args: argparse.Namespace) -> int:
    """Coverage-guided fuzzing of one runtime bytecode."""
    from .evm_fuzz import coverage_fuzz

    seeds = [bytes.fromhex(s[2:] if s.startswith("0x") else s) for s in args.seed_calldata]
    report = coverage_fuzz(_read_hex(args.code), seeds, iterations=args.iterations, seed=args.seed)
    print(json.dumps(report.to_dict(), indent=2))
    return 0


def cmd_evm_exec(args: argparse.Namespace) -> int:
    """Execute bytecode on anvil when available, otherwise the local EVM."""
    from .execution import run_routed

    calldata = bytes.fromhex(args.calldata[2:] if args.calldata.startswith("0x")
                             else args.calldata) if args.calldata else b""
    routed = run_routed(_read_hex(args.code), calldata, prefer=args.engine,
                        address=int(args.address, 0), caller=int(args.caller, 0),
                        value=int(args.value, 0))
    payload = routed.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        result = routed.result
        print(f"engine={routed.engine} requested={routed.requested}")
        print(f"  reason: {routed.reason}")
        print(f"  succeeded={result.get('succeeded')} halt={result.get('halt')}")
        print(f"  return_data={result.get('return_data', '')[:74]}")
    return 0 if routed.result.get("succeeded") else 1


def cmd_verified_model(args: argparse.Namespace) -> int:
    """Attest a deployment, model its source, and certify it -- or model a surface."""
    from .ingest.verified import build_decompiled_model, build_verified_model

    if args.decompiled:
        result = build_decompiled_model(Path(args.decompiled).read_text(), name=args.name)
    else:
        runtime = _read_hex(args.runtime) if args.runtime else None
        result = build_verified_model(args.chain_id, args.address,
                                      runtime_code=runtime, max_depth=args.max_depth)
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.status == "CERTIFIED" else 1


def cmd_benchmark(args: argparse.Namespace) -> int:
    """Measured recall over a manifest of cases: list, fetch, run."""
    from .benchmark import fetch_case, load_manifest, run_all, write_scorecard
    from .benchmark.run import compare_scorecards

    if args.action == "model":
        from .benchmark.model import run_model_benchmark

        only = {c.strip() for c in args.only.split(",") if c.strip()} or None
        scorecard = run_model_benchmark(max_depth=args.max_depth, only=only)
        if args.json:
            print(json.dumps(scorecard.to_dict(), indent=2))
        else:
            print(scorecard.render())
        return 0 if scorecard.meets_target else 1

    root = Path(args.root)
    manifest = Path(args.manifest) if args.manifest else root / "manifest.json"
    try:
        cases = load_manifest(manifest)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"benchmark: {exc}", file=sys.stderr)
        return 2
    if args.only:
        wanted = {c.strip() for c in args.only.split(",") if c.strip()}
        cases = [c for c in cases if c.id in wanted]
        missing = wanted - {c.id for c in cases}
        if missing:
            print(f"benchmark: no such case(s): {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
    if args.kind:
        cases = [c for c in cases if c.kind == args.kind]
    if not cases:
        print("benchmark: no cases selected", file=sys.stderr)
        return 2

    if args.action == "list":
        for case in cases:
            print(f"{case.id:<28} {case.kind:<10} {case.klass:<16} "
                  f"{case.contract:<22} depth={case.max_depth} budget={case.budget}")
        return 0

    if args.action == "fetch":
        failures = 0
        for case in cases:
            try:
                where = fetch_case(case, root)
                print(f"{case.id:<28} {where}")
            except Exception as exc:
                failures += 1
                print(f"{case.id:<28} FAILED {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1 if failures else 0

    scorecard = run_all(cases, root, progress=not args.json)
    regressions = []
    if getattr(args, "baseline", ""):
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"benchmark: baseline: {exc}", file=sys.stderr)
            return 2
        regressions = compare_scorecards(baseline, scorecard)
        for reg in regressions:
            print(f"REGRESSION {reg.case_id}: {reg.before} -> {reg.after} "
                  f"({reg.reason})", file=sys.stderr)
    # The published recall claim is checked against ``results.json``, so a
    # narrowed run (``--only``/``--kind``) must not overwrite it: it would
    # replace the evidence for the whole corpus with a subset and the honesty
    # binding in ``tests/test_capability.py`` would fail. Write the projection
    # only for a run that covered every case in the manifest.
    whole_manifest = ({c.id for c in cases}
                      == {c.id for c in load_manifest(manifest)})
    if not whole_manifest and not args.out and not args.json:
        print("benchmark: partial run; results.json is left as the full-corpus "
              "evidence (use --out PATH to write this subset)", file=sys.stderr)
    payload = write_scorecard(
        scorecard,
        json_path=Path(args.out) if args.out else root / "scorecard.json",
        md_path=None if args.json else (Path(args.out).with_suffix(".md")
                                        if args.out else root / "scorecard.md"),
        title=args.title,
        evidence_path=(None if args.out or not whole_manifest
                       else root / "results.json"),
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        kinds = "; ".join(f"{k} {v['hits']} of {v['vulnerable']}"
                          for k, v in sorted(scorecard.by_kind().items()))
        print(f"\n{scorecard.hits} of {scorecard.vulnerable_total} vulnerable "
              f"cases reproduced ({scorecard.recall:.0%}); "
              f"{scorecard.controls_clean} of {scorecard.control_total} controls "
              f"clean; {scorecard.false_positives} false positive(s)"
              + (f"; by kind: {kinds}" if kinds else ""))
    if regressions and getattr(args, "fail_on_regression", False):
        return 1
    return 0 if scorecard.total() else 2


def cmd_mission(args: argparse.Namespace) -> int:
    """Run the source pipeline and leave a resumable mission artifact."""
    from .mission import run_mission
    from .pipeline import PipelineConfig

    config = PipelineConfig(
        source_path=args.source,
        contract_name=args.contract or "",
        compiler_ast=getattr(args, "compiler_ast", False),
        project_root=getattr(args, "project_root", "") or "",
        max_depth=args.depth,
        certify_max_sequences=getattr(args, "certify_budget", 1_000_000),
        time_budget=getattr(args, "time_budget", 0.0),
        protocol=getattr(args, "protocol", True),
        control_source=args.control_source or "",
        control_contract=args.control_contract or "",
        patch=bool(getattr(args, "patch", False)),
        derive_control=bool(getattr(args, "derive_control", False)),
        auto_control=not bool(getattr(args, "no_auto_control", False)),
        write_finding=not args.no_finding,
        findings_root=args.findings,
        evidence_root=args.evidence,
        in_scope=True if args.in_scope else None,
        authorization_gate_passed=True if args.authorized else None,
        scope_reference=args.scope_reference or "",
        run_poc=args.poc,
        severity=getattr(args, "severity", "") or "",
        dataflow=args.dataflow,
        scan_leads=getattr(args, "scan_leads", True),
        provision=getattr(args, "provision", False),
        install_tools=getattr(args, "install_tools", False),
        auto_install=getattr(args, "auto_install", None),
        model_gaps=getattr(args, "model_gaps", False),
    )
    try:
        program = None
        policy_ref = getattr(args, "policy", "")
        policy_url = getattr(args, "policy_url", "")
        if policy_ref:
            program = json.loads(Path(policy_ref).read_text(encoding="utf-8"))
            if not isinstance(program, dict):
                raise ValueError("the policy file must be a JSON object")
        elif policy_url:
            # The official policy is read, not retyped: its text, retrieval time
            # and content hash come from the document itself. An unreadable
            # policy leaves the record empty, and the gate blocks the eligibility as unverified.
            from .mission import program_from_policy_source

            program = program_from_policy_source(
                policy_url, program=getattr(args, "program", ""),
                severity=getattr(args, "severity", ""))
            if not program.get("policy_text"):
                print(f"mission: the official policy at {policy_url!r} could not be "
                      f"read ({program.get('retrieval_error', 'unknown error')}); "
                      "the eligibility gate will report the policy as unverified",
                      file=sys.stderr)
        corpus = None
        known_ref = getattr(args, "known_issues", "")
        if known_ref:
            corpus = _load_known_corpus(
                known_ref, getattr(args, "known_issues_root", DEFAULT_KNOWN_ROOT))
            if corpus is None:
                print(f"mission: no known-issue corpus for {known_ref!r}; run "
                      f"`blackheart preflight` first", file=sys.stderr)
                return 2
        if program is not None and corpus is None:
            print("mission: a policy-gated mission needs the program's own "
                  "known-issue corpus before any payable determination; run "
                  "`blackheart preflight --program ... --doc ...` and pass "
                  "--known-issues", file=sys.stderr)
            return 2
        deployment = None
        deployment_ref = getattr(args, "deployment", "")
        if deployment_ref:
            loaded = json.loads(Path(deployment_ref).read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("the deployment binding must be a JSON object")
            deployment = loaded
        elif getattr(args, "deployment_address", ""):
            # `deployment bind` is the default path: one command resolves the
            # chain, fetches the verified source, recompiles it, binds the
            # runtime, records equivalence and emits the record. A blocked bind
            # is carried as-is so the mission reports the blocker instead of
            # treating the deployment as unknown.
            from .ingest.deployment import bind_deployment, read_source_tree

            deployment_source = (getattr(args, "deployment_source", "")
                                 or getattr(args, "source", ""))
            local_source = (read_source_tree(deployment_source)
                            if deployment_source else None)
            deployment = bind_deployment(
                args.deployment_address, args.deployment_chain,
                repository=getattr(args, "repository", ""),
                commit=getattr(args, "commit", ""),
                rpc_url=getattr(args, "deployment_rpc", ""),
                component=args.contract or "",
                local_source=local_source).to_dict()
        cache = None
        if getattr(args, "dedupe", False) and not getattr(args, "no_cache", False):
            from .intelligence import QueryCache, default_cache_dir

            cache = QueryCache(getattr(args, "cache", "") or default_cache_dir(),
                               ttl=getattr(args, "ttl", 86400))
        searcher = None
        if getattr(args, "dedupe", False):
            from .intelligence import SearchRouter

            searcher = SearchRouter()
        review = None
        if getattr(args, "review", False):
            from .mission import REVIEW_INSTRUCTIONS, review_prompt
            from .providers.router import build_router
            from .reviewer import independent_review

            router = build_router()
            policy_text = str((program or {}).get("policy_text") or "")

            def review(record, result, _router=router, _policy=policy_text):
                return independent_review(
                    _router, review_prompt(record, result, policy_text=_policy),
                    primary=getattr(args, "reviewer_model", ""),
                    system=REVIEW_INSTRUCTIONS,
                    probe=getattr(args, "review_probe", True))

        artifacts = run_mission(
            config, directory=args.out or None, program=program, corpus=corpus,
            dedupe=getattr(args, "dedupe", False), searcher=searcher, cache=cache,
            allow_fallback=getattr(args, "allow_fallback", True),
            assume_known=getattr(args, "assume_known", False),
            deployment=deployment, severity=getattr(args, "severity", "") or "",
            review=review)
    except (OSError, ValueError, TypeError) as exc:
        print(f"mission failed: {exc}", file=sys.stderr)
        return 2
    payload = artifacts.to_dict()
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(artifacts.result.verdict_line())
        if artifacts.payable is not None:
            payable = artifacts.payable
            print(f"payable: {payable.determination} ({payable.disposition})")
            if payable.pricing:
                print(f"  severity {payable.pricing.get('severity') or '-'} priced "
                      f"from the program's table: "
                      f"{payable.pricing.get('reward_available')}")
            if payable.deployment:
                print(f"  deployment {payable.deployment.get('status', '')} "
                      f"{payable.deployment.get('address', '')}")
            for blocker in payable.blockers:
                print(f"  blocker: {blocker}")
        print(f"artifacts: {artifacts.directory}")
    if artifacts.payable is not None and not artifacts.payable.stops_here:
        return 1
    return 1 if artifacts.result.status in {"BLOCKED", "ERROR", "UNMODELLED"} else 0


def cmd_driver(args: argparse.Namespace) -> int:
    """One mission: authorization -> hunt -> adversary -> pipeline -> bounty gate."""
    from .driver import DriverConfig, run_driver

    policy: dict = {}
    if args.policy:
        try:
            policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"driver: cannot read policy {args.policy}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(policy, dict):
            print("driver: the policy must be a JSON object", file=sys.stderr)
            return 2
    known = None
    if args.known_issues:
        try:
            known = _load_known_corpus(args.known_issues, args.known_issues_root)
        except Exception as exc:  # noqa: BLE001 -- a bad corpus is a refusal
            print(f"driver: cannot load known issues {args.known_issues}: {exc}",
                  file=sys.stderr)
            return 2
        if known is None:
            print(f"driver: no known-issue corpus for {args.known_issues!r}; run "
                  "`blackheart preflight` first", file=sys.stderr)
            return 2
    authorization = {
        "program": args.program or policy.get("program") or "",
        "authorized_by": args.authorized_by or "",
        "scope": list(args.scope or []),
    }
    policy_source = getattr(args, "policy_url", "") or ""
    if policy_source and not policy:
        from .mission import program_from_policy_source

        policy = program_from_policy_source(
            policy_source,
            program=authorization["program"],
            severity=args.severity or "")
        if policy.get("retrieval_error"):
            print(f"driver: cannot read policy {policy_source}: "
                  f"{policy['retrieval_error']}", file=sys.stderr)
            return 2
    result = run_driver(DriverConfig(
        source=args.source,
        contract=args.contract or "",
        program=policy,
        policy_source=policy_source,
        authorization=authorization,
        profile=args.profile or "",
        protocol=args.protocol,
        depth=args.depth,
        max_sequences=args.max_sequences,
        certify_max_sequences=args.certify_budget,
        corpus_sequences=args.corpus_sequences,
        random_runs=args.random_runs,
        strategies=tuple(args.strategy or ()),
        known_issues=known,
        known_issues_root=getattr(args, "known_issues_root", DEFAULT_KNOWN_ROOT),
        dedupe=args.dedupe,
        severity=args.severity or "",
        output=args.out or "",
    ))
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.verdict_line())
        for stage in result.stages:
            extra = f" ({stage.get('error')})" if stage.get("error") else ""
            print(f"  {stage['stage']:9} {stage['status']}{extra}")
        print(f"  decision: {result.decision}")
        print(f"  wrote: {result.output_path}")
    return 2 if result.decision in ("REFUSED", "UNMODELLED") else (
        1 if result.decision == "NO_DECISION" else 0)


def cmd_delta_audit(args: argparse.Namespace) -> int:
    """Attack the change: delta surface -> model -> certify -> value -> residual.

    The changed files/functions since ``--since`` are reported first, then the
    existing source pipeline runs and its verdict is read into the shared
    pursuit residual. No new engine; a stopped run names what it could not see.
    """
    from .delta_audit import delta_audit

    try:
        r = delta_audit(
            args.source,
            base_ref=args.since,
            require_delta=args.require_delta,
            scope=args.scope,
            contract=args.contract,
            control_source=args.control_source,
            control_contract=args.control_contract,
            protocol=args.protocol,
            depth=args.depth,
            profile=args.profile,
            actor=args.actor,
            time_budget=args.time_budget,
            allow_unscanned=tuple(args.allow_unscanned),
        )
    except Exception as exc:  # noqa: BLE001 - reported, never a false clean
        print(f"delta-audit failed: {exc}", file=sys.stderr)
        return 2
    payload = r.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(r.line())
        for note in r.notes:
            print(f"  - {note}")
        funcs = r.delta.get("functions") or []
        if funcs:
            print("  changed functions: " + ", ".join(funcs))
        for a in r.next_actions:
            print(f"  next: {a.action} [{a.cost}] -- {a.why}")
    return 0 if r.status in ("REPRODUCED", "CERTIFIED_LEAD") else 2


def cmd_pipeline(args: argparse.Namespace) -> int:
    """Close the loop: verified deployment -> model -> price -> verify -> finding.

    ``--source`` runs the same loop on a local tree with no attestation: the
    certifier supplies the hypothesis, the value engine prices it, a fresh model
    independently re-runs it, and an optional Foundry PoC proves it. A local run
    never claims a deployment binding.
    """
    from .pipeline import PipelineConfig, PipelineStage, run_pipeline, run_source_pipeline
    from .toolchain.enforce import load_record

    record = None
    if args.compatibility:
        try:
            record = load_record(args.compatibility)
        except (OSError, ValueError, TypeError) as exc:
            print(f"could not load compatibility record: {exc}", file=sys.stderr)
            return 2
    try:
        constructor_args = (json.loads(args.constructor_args)
                            if getattr(args, "constructor_args", "") else [])
        if not isinstance(constructor_args, list):
            raise ValueError("--constructor-args must be a JSON list")
    except (ValueError, TypeError) as exc:
        print(f"invalid --constructor-args: {exc}", file=sys.stderr)
        return 2
    if not getattr(args, "source", ""):
        if args.chain_id is None or not args.address:
            print("pipeline needs either --source PATH or --chain-id and --address",
                  file=sys.stderr)
            return 2
    config = PipelineConfig(
        chain_id=args.chain_id or 0,
        address=args.address or "",
        source_path=getattr(args, "source", "") or "",
        contract_name=getattr(args, "contract", "") or "",
        protocol=getattr(args, "protocol", False),
        protocol_infer_links=getattr(args, "protocol_infer_links", True),
        ast_path=getattr(args, "ast", "") or "",
        compiler_ast=getattr(args, "compiler_ast", False),
        compiler=getattr(args, "compiler", "") or "",
        project_root=getattr(args, "project_root", "") or "",
        include_paths=tuple(getattr(args, "include_path", []) or ()),
        remappings=tuple(getattr(args, "remapping", []) or ()),
        control_source=getattr(args, "control_source", "") or "",
        control_contract=getattr(args, "control_contract", "") or "",
        derive_control=bool(getattr(args, "derive_control", False)),
        auto_control=not getattr(args, "no_auto_control", False),
        patch=getattr(args, "patch", False),
        scan_leads=getattr(args, "scan_leads", True),
        provision=getattr(args, "provision", False),
        install_tools=getattr(args, "install_tools", False),
        auto_install=getattr(args, "auto_install", None),
        model_gaps=getattr(args, "model_gaps", False),
        math=getattr(args, "math", False),
        math_budget=getattr(args, "math_budget", 4_000),
        control_address=args.control_address or "",
        max_depth=args.max_depth,
        certify_max_sequences=getattr(args, "certify_budget", 200_000),
        time_budget=getattr(args, "time_budget", 0.0),
        plan=getattr(args, "plan", False),
        plan_depth=getattr(args, "plan_depth", 6),
        plan_attempts=getattr(args, "plan_attempts", 20_000),
        plan_time_budget=getattr(args, "plan_budget", 0.0),
        plan_goals=tuple(getattr(args, "plan_goals", []) or ()),
        profile=getattr(args, "profile", "") or "",
        actor=getattr(args, "actor", "") or "",
        repository=args.repository,
        commit=args.commit,
        findings_root=args.findings,
        evidence_root=args.evidence,
        reports_root=args.reports,
        write_finding=not args.no_finding,
        write_report=args.report,
        reviewer=args.reviewer,
        in_scope=True if args.in_scope else None,
        authorization_gate_passed=True if args.authorized else None,
        scope_reference=args.scope_reference or "",
        compatibility=record,
        rpc=getattr(args, "rpc", "") or "",
        block=getattr(args, "block", None),
        run_poc=getattr(args, "poc", False),
        require_independent_engine=getattr(args, "require_independent_engine", False),
        run_mutation_audit=getattr(args, "mutation_audit", False),
        mutation_classes=tuple(getattr(args, "mutation_class", []) or ()),
        dataflow=getattr(args, "dataflow", False),
        manipulation=getattr(args, "manipulation", False),
        flash=getattr(args, "flash", False),
        financial=getattr(args, "financial", False),
        unnamed=getattr(args, "unnamed", False),
        unnamed_execute=getattr(args, "unnamed_execute", False),
        constructor_args=constructor_args,
        proxy=getattr(args, "proxy", False),
        fork_repro_spec=getattr(args, "fork_repro", "") or "",
        fork_repro_rpc=getattr(args, "fork_repro_rpc", "") or "",
        fork_repro_block=getattr(args, "fork_repro_block", None),
        allow_unscanned=tuple(getattr(args, "allow_unscanned", []) or ()),
        require_belief=getattr(args, "require_belief", False),
    )
    result = (run_source_pipeline(config) if config.source_path
              else run_pipeline(config))
    if getattr(args, "engines", "") and config.source_path:
        from .engines.stage import DEFAULT_ENGINES, run_engine_stage

        names = tuple(s.strip() for s in args.engines.split(",") if s.strip())
        stage_report = run_engine_stage(
            config.source_path,
            compatibility=record,
            engines=names or DEFAULT_ENGINES,
            workspace=getattr(args, "engines_workdir", "") or None,
            options=({"timeout_s": args.engine_timeout}
                     if getattr(args, "engine_timeout", 0) else None),
            generate_harness=getattr(args, "generate_harness", False),
            contract=(getattr(args, "harness_contract", "")
                      or config.contract_name or ""),
            asset=getattr(args, "harness_asset", ""),
            harness_template=getattr(args, "harness_template", ""),
            control=getattr(args, "harness_control", ""),
            oracle=getattr(args, "harness_oracle", ""),
            control_oracle=getattr(args, "harness_control_oracle", ""),
            target_component=(getattr(args, "harness_contract", "")
                              or config.contract_name
                              or getattr(record, "target_component", "")),
            repository=(getattr(args, "repository", "")
                        or getattr(record, "repository", "")),
            commit=(getattr(args, "commit", "") or getattr(record, "commit", "")),
            # The model stage calls the same contract ``ingest:<name>``; one
            # record must cover both stages of one pipeline run.
            aliases=((f"ingest:{config.contract_name}",)
                     if config.contract_name else ()),
        )
        result.external_engines = stage_report.to_dict()
        result.stages.append(PipelineStage(
            "engines",
            "LEADS" if stage_report.findings else "NO_LEAD",
            stage_report.verdict_line(),
            stage_report.to_dict(),
        ))
    payload = result.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        where = (f"source={config.source_path} contract={config.contract_name or result.target}"
                 if config.source_path else
                 f"chain={result.chain_id} address={result.address}")
        print(f"pipeline {where} status={result.status}")
        for stage in result.stages:
            print(f"  {stage.stage:9} {stage.status:18} {stage.summary}")
        print(result.verdict_line())
        if result.external_engines:
            for e in result.external_engines.get("entries", []):
                print(f"  engine   {e['engine']:8} {e['state']:18} "
                      f"invoked={'yes' if e['invoked'] else 'no':3} "
                      f"findings={e['finding_count']}")
            print(f"  {result.external_engines.get('verdict', '')}")
        if result.finding_id:
            print(f"  finding: {result.finding_id} ({result.finding_status})")
        if result.report_path:
            print(f"  report: {result.report_path}")

    if getattr(args, "sarif", "") or getattr(args, "baseline", "") or getattr(args, "write_baseline", ""):
        from .baseline import compare, create, dumps as baseline_dumps
        from .findings import FindingRepository
        from .findings.sarif import dumps as sarif_dumps, to_sarif, validate

        records = FindingRepository(args.findings).all()
        if getattr(args, "sarif", ""):
            document = to_sarif(records)
            errors = validate(document)
            if errors:
                print("SARIF validation failed: " + "; ".join(errors), file=sys.stderr)
                return 2
            Path(args.sarif).parent.mkdir(parents=True, exist_ok=True)
            Path(args.sarif).write_text(sarif_dumps(document), encoding="utf-8")
            print(f"  SARIF: {args.sarif} ({len(records)} finding(s))")
        if getattr(args, "write_baseline", ""):
            Path(args.write_baseline).parent.mkdir(parents=True, exist_ok=True)
            Path(args.write_baseline).write_text(
                baseline_dumps(create(records)), encoding="utf-8")
            print(f"  baseline: {args.write_baseline} ({len(records)} finding(s))")
        if getattr(args, "baseline", ""):
            diff = compare(json.loads(Path(args.baseline).read_text(encoding="utf-8")), records)
            print(f"  baseline diff: {len(diff.new)} new, {len(diff.resolved)} resolved, "
                  f"{len(diff.changed)} changed, {len(diff.unchanged)} unchanged")
            if diff.new and getattr(args, "fail_on_new", False):
                return 1
    return {
        "VERIFIED": 0, "REPRODUCED": 0, "NO_VIOLATION": 0,
        "CERTIFIED_LEAD": 1, "ERROR": 1, "INCOMPLETE": 1,
        "BLOCKED": 2, "NOT_VERIFIED": 3, "UNMODELLED": 3,
    }.get(result.status, 1)


def _closure_record(path: str):
    from .toolchain.enforce import load_record
    if not path:
        return None
    try:
        return load_record(path)
    except (OSError, ValueError, TypeError) as exc:
        raise SystemExit(f"could not load compatibility record: {exc}")


def _closure_sources(path: str):
    from .control import load_source_tree
    from .ingest.solidity import scan_source, tree_registry
    from pathlib import Path as _Path
    root = _Path(path)
    files = load_source_tree(root) if root.is_dir() else {root.name: root.read_text(encoding="utf-8")}
    scanned = [contract for name, text in files.items()
               for contract in scan_source(text, name)]
    return files, tree_registry(scanned)


def _closure_steps(path: str):
    candidate = Path(path)
    text = candidate.read_text(encoding="utf-8") if candidate.exists() else path
    payload = json.loads(text)
    if not isinstance(payload, list):
        raise SystemExit("steps JSON must be a list")
    return [AttackStep(index=i, actor=str(s.get("actor", "attacker")),
                       action=str(s["action"]), params=dict(s.get("params") or {}),
                       target_contract=str(s.get("target_contract", "")))
            for i, s in enumerate(payload)]


def _parse_link_pairs(text: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    """Parse ``CALLER.OP=CALLEE.OP:a=b,c=d`` into a link key and pairs."""
    key, _, raw = text.partition(":")
    pairs: list[tuple[str, str]] = []
    for item in raw.split(",") if raw else ():
        item = item.strip()
        if not item:
            continue
        left, sep, right = item.partition("=")
        if not sep or not left.strip() or not right.strip():
            raise SystemExit(f"link map must be source=target: {item!r}")
        pairs.append((left.strip(), right.strip()))
    return key.strip(), tuple(pairs)


def _closure_payload(args, payload: dict) -> int:
    if getattr(args, "out", ""):
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


def cmd_closure(args: argparse.Namespace) -> int:
    """The additive closure surface: protocol, control, bytecode, mutation, plan, corpus, review, poc, market."""
    kind = args.closure_cmd
    try:
        if kind == "coverage":
            from .ingest.model_coverage import coverage_for_contract
            from .ingest.synthesize import synthesize

            _files, surfaces = _closure_sources(args.source)
            wanted = getattr(args, "contract", "") or ""
            if wanted and wanted not in surfaces:
                raise SystemExit(f"contract not found in source: {wanted}")
            selected = {wanted: surfaces[wanted]} if wanted else surfaces
            if not selected:
                raise SystemExit("no contract surface recovered from the source")
            out: dict[str, dict] = {}
            for name, surface in selected.items():
                target, report = synthesize(surface, registry=surfaces)
                cov = coverage_for_contract(surface, report, target, tree=surfaces)
                out[name] = {"coverage": cov.to_dict(), "report": report.__dict__}
            return _closure_payload(args, {"contracts": out})

        if kind == "protocol":
            from .ingest.protocol import Link, build_protocol
            from .discovery.certify import certify_exhaustive
            _files, surfaces = _closure_sources(args.source)
            specs: dict[str, dict[str, tuple[tuple[str, str], ...]]] = {}
            for text in args.link or []:
                key = text.split(":", 1)[0]
                specs.setdefault(key, {"params": (), "returns": ()})
            for text in getattr(args, "link_param", ()) or ():
                key, pairs = _parse_link_pairs(text)
                specs.setdefault(key, {"params": (), "returns": ()})["params"] = pairs
            for text in getattr(args, "link_return", ()) or ():
                key, pairs = _parse_link_pairs(text)
                specs.setdefault(key, {"params": (), "returns": ()})["returns"] = pairs
            links = []
            for text, maps in specs.items():
                left, right = text.split("=", 1)
                caller, cop = left.split(".", 1)
                callee, eop = right.split(".", 1)
                links.append(Link(caller, cop, callee, eop,
                                  param_map=maps["params"],
                                  return_map=maps["returns"]))
            graph = None
            if getattr(args, "compiler_callgraph", False):
                from .ingest.callgraph import infer_calls_compiler
                graph = infer_calls_compiler(args.source, surfaces)
            target, report = build_protocol(surfaces, links=tuple(links),
                                            name=args.name,
                                            infer_links=getattr(args, "infer", False),
                                            graph=graph)
            payload = {"target": target.to_dict(), "report": report.to_dict()}
            if args.certify:
                cert = certify_exhaustive(target, max_depth=args.max_depth)
                payload["certificate"] = cert.to_dict()
            return _closure_payload(args, payload)

        if kind == "control":
            from .control import build_control, compare_sequence, discover_control_commit
            _tf, target_surfaces = _closure_sources(args.target_source)
            control_files = {}
            discovered = None
            if args.control_source:
                control_files = _closure_sources(args.control_source)[0]
            elif args.repo and args.vulnerable_commit:
                dest = Path(args.control_dest) / args.vulnerable_commit[:12]
                discovered = discover_control_commit(
                    args.repo, args.vulnerable_commit, dest,
                    paths=tuple(args.path or ()), depth=args.depth)
                if discovered.status != "FETCHED":
                    return _closure_payload(args, {"control_source": discovered.to_dict(),
                                                   "differential": {"status": "BLOCKED",
                                                                    "reason": discovered.reason}})
                control_files = discovered.files
            else:
                raise ValueError("supply --control-source or --repo with --vulnerable-commit")
            control = build_control(control_files, contract_name=args.contract)
            chosen = (target_surfaces.get(args.contract) if args.contract
                      else next(iter(target_surfaces.values()), None))
            if chosen is None:
                raise SystemExit("target contract not found")
            from .ingest.synthesize import synthesize
            target, _ = synthesize(chosen)
            result = compare_sequence(target, control, _closure_steps(args.steps),
                                      compatibility=_closure_record(args.compatibility),
                                      repository=args.repository, commit=args.commit)
            payload = {"control": control.to_dict(),
                       "differential": result.to_dict()}
            if discovered is not None:
                payload["control_source"] = discovered.to_dict()
            return _closure_payload(args, payload)

        if kind == "bytecode":
            from .bytecode import verify_runtime_hex
            text = Path(args.runtime).read_text(encoding="utf-8").strip()
            witness = json.loads(Path(args.witness).read_text(encoding="utf-8"))
            storage = {}
            for item in args.storage or []:
                key, value = item.split("=", 1)
                storage[int(key, 0)] = int(value, 0)
            result = verify_runtime_hex(text, witness, expect_revert=args.expect_revert,
                                        expected_storage=storage or None)
            return _closure_payload(args, result.to_dict())

        if kind == "mutate":
            from .assurance.mutation import audit_mutations
            from .ingest.synthesize import synthesize
            _files, surfaces = _closure_sources(args.source)
            chosen = surfaces.get(args.contract) if args.contract else next(iter(surfaces.values()), None)
            if chosen is None:
                raise SystemExit("contract not found")
            target, _ = synthesize(chosen)
            audit = audit_mutations(target, classes=tuple(args.mutation_class or ()),
                                    max_depth=args.max_depth)
            return _closure_payload(args, audit.to_dict())

        if kind == "plan":
            from .planner import plan_from_policy
            from .objectives import TargetProfile
            from .program_intel.normalize import PolicyNormalizer
            policy = PolicyNormalizer().normalize(
                Path(args.policy).read_text(encoding="utf-8"),
                program=args.program, source_url=args.source_url)
            profile = TargetProfile(**json.loads(Path(args.profile).read_text(encoding="utf-8")))
            return _closure_payload(args, plan_from_policy(policy, profile).to_dict())

        if kind == "corpus":
            from .corpus import CorpusStore
            if (args.queue_claim or args.queue_complete or args.queue_fail
                    or args.queue_recover):
                from .distributed import LeaseQueue
                queue = LeaseQueue(args.queue or (args.path + ".queue"),
                                   ttl=args.ttl)
                keys = json.loads(args.keys) if args.keys else []
                if args.queue_recover:
                    return _closure_payload(args, queue.recover_stale(keys))
                if args.queue_claim:
                    if not args.worker:
                        raise ValueError("--worker is required to claim")
                    return _closure_payload(args, {
                        "leases": [l.to_dict() for l in queue.claim(
                            args.worker, keys, limit=args.limit)],
                        "stats": queue.stats().to_dict()})
                if args.queue_complete:
                    if not args.worker:
                        raise ValueError("--worker is required to complete")
                    return _closure_payload(args, queue.complete(
                        args.worker, args.queue_complete, args.epoch,
                        verdict=args.verdict or "DONE",
                        result=json.loads(args.result) if args.result else None))
                return _closure_payload(args, queue.fail(
                    args.worker, args.queue_fail, args.epoch,
                    error=args.error or "worker reported failure"))
            store = CorpusStore(args.path)
            if args.invalidate:
                entry = store.invalidate(json.loads(args.invalidate),
                                         reason=args.reason or "operator invalidated")
                return _closure_payload(args, entry.to_dict())
            if args.pending:
                return _closure_payload(args, {"pending": store.pending(json.loads(args.pending))})
            if args.export_shard:
                return _closure_payload(args, store.export_shard(args.export_shard))
            if args.merge_shard:
                return _closure_payload(args, store.merge_shard(args.merge_shard))
            if args.add:
                entry = store.add(json.loads(args.add), verdict=args.verdict,
                                  result=json.loads(args.result) if args.result else None)
                return _closure_payload(args, entry.to_dict())
            if args.verify:
                return _closure_payload(args, store.verify_integrity())
            return _closure_payload(args, {"entries": [e.to_dict() for e in store.all()]})

        if kind == "review":
            from .providers.router import build_router
            from .reviewer import independent_review
            prompt = Path(args.prompt).read_text(encoding="utf-8")
            router = build_router(budget=_budget_from_args(args))
            outcome = independent_review(router, prompt, primary=args.primary,
                                         probe=not args.no_probe)
            return _closure_payload(args, outcome.to_dict())

        if kind == "poc":
            from .ingest.deploy import plan_deployment
            from .pocgen import PocCandidate, execute_source_poc, render_source_poc
            files, surfaces = _closure_sources(args.source)
            chosen = surfaces.get(args.contract) if args.contract else next(iter(surfaces.values()), None)
            if chosen is None:
                raise SystemExit("contract not found")
            helpers = []
            for item in args.helper or []:
                name, _, raw = item.partition("=")
                helpers.append((name, json.loads(raw or "[]")))
            constructor_args = (json.loads(args.constructor_args)
                                if args.constructor_args else None)
            deployment = plan_deployment(
                files, chosen.name, constructor_args=constructor_args,
                proxy=args.proxy, helper_deployments=tuple(helpers))
            if deployment.ready:
                candidate = render_source_poc(
                    files, chosen.name, chosen.path, _closure_steps(args.steps),
                    args.invariant, constructor_args=constructor_args,
                    deployed_address=args.deployed_address,
                    proxy=args.proxy, helper_deployments=tuple(helpers))
            else:
                candidate = PocCandidate(
                    "UNSUPPORTED", invariant_id=args.invariant,
                    reason="deployment plan is BLOCKED: " + "; ".join(
                        step.reason for step in deployment.steps if not step.ready))
            outcome = execute_source_poc(
                candidate, compatibility=_closure_record(args.compatibility),
                target_component=f"ingest:{chosen.name}", repository=args.repository,
                commit=args.commit, fork_url=args.fork_url,
                fork_block=args.fork_block)
            return _closure_payload(args, {"candidate": candidate.to_dict(),
                                           "deployment": deployment.to_dict(),
                                           "run": outcome.as_dict()})

        if kind == "truth":
            from .ingest.truth import deployment_truth
            from .rpc import resolve_rpc
            rpc = args.rpc or resolve_rpc("mainnet").url
            if not rpc:
                raise ValueError("no live RPC endpoint resolved; pass --rpc")
            return _closure_payload(args, deployment_truth(
                args.address, rpc, at_block=args.block,
                bind_runtime=not getattr(args, "no_bind_runtime", False)).to_dict())

        if kind == "equivalence":
            from .ingest.equivalence import check_equivalence
            files, _surfaces = _closure_sources(args.source)
            runtime = bytes.fromhex(Path(args.runtime).read_text(encoding="utf-8").strip()
                                    .removeprefix("0x"))
            expected_abi = (json.loads(Path(args.abi).read_text(encoding="utf-8"))
                            if args.abi else None)
            expected_layout = (json.loads(Path(args.storage_layout).read_text(
                encoding="utf-8")) if args.storage_layout else None)
            expected_ast = (json.loads(Path(args.ast).read_text(encoding="utf-8"))
                            if args.ast else None)
            raw_args = (getattr(args, "constructor_args", "") or "").removeprefix("0x")
            try:
                constructor_args = bytes.fromhex(raw_args)
            except ValueError:
                print("closure: --constructor-args is not hex", file=sys.stderr)
                return 2
            report = check_equivalence(files, runtime, compiler=args.compiler,
                                       expected_abi=expected_abi,
                                       expected_storage_layout=expected_layout,
                                       expected_ast=expected_ast,
                                       constructor_args=constructor_args)
            return _closure_payload(args, report.to_dict())

        if kind == "deploy-plan":
            from .ingest.deploy import plan_deployment
            files, surfaces = _closure_sources(args.source)
            chosen = surfaces.get(args.contract) if args.contract else next(iter(surfaces.values()), None)
            if chosen is None:
                raise ValueError("contract not found")
            helpers = []
            for item in args.helper or []:
                name, _, raw = item.partition("=")
                helpers.append((name, json.loads(raw or "[]")))
            plan = plan_deployment(
                files, chosen.name,
                constructor_args=(json.loads(args.constructor_args)
                                  if args.constructor_args else None),
                proxy=args.proxy, helper_deployments=tuple(helpers))
            return _closure_payload(args, plan.to_dict())

        if kind == "certify":
            from .discovery.certify import certify_directed
            from .ingest.protocol import build_protocol

            files, surfaces = _closure_sources(args.source)
            selected = dict(surfaces)
            if args.contract:
                chosen = surfaces.get(args.contract)
                if chosen is None:
                    raise ValueError(f"contract {args.contract!r} not found")
                selected = {chosen.name: chosen}
                if args.asset:
                    if args.asset not in surfaces:
                        raise ValueError(f"asset contract {args.asset!r} not found")
                    selected[args.asset] = surfaces[args.asset]
            protocol, report = build_protocol(selected, infer_links=True)
            cert = certify_directed(
                protocol, max_depth=args.depth, max_states=args.max_states,
                beam_width=args.beam, param_sets=args.param_sets,
                invariant_id=args.invariant)
            return _closure_payload(args, {
                "certificate": cert.to_dict(), "protocol": report.to_dict(),
            })

        if kind == "foundry":
            from .ingest.foundry import run_foundry_test
            files, surfaces = _closure_sources(args.source)
            if getattr(args, "generate_invariant", False):
                from .ingest.generated_invariant import (
                    render_surface_invariant, run_generated_invariant,
                )
                chosen = (surfaces.get(args.contract) if args.contract
                          else next(iter(surfaces.values()), None))
                if chosen is None:
                    raise ValueError("contract not found")
                # --test-name defaults to test_witness for --auto; a generated
                # invariant must keep an invariant_ name so forge runs it as a
                # fuzzed invariant rather than once as a unit test.
                generated_test = (args.test_name
                                  if args.test_name != "test_witness"
                                  else "invariant_generated")
                generated = render_surface_invariant(
                    files, chosen.name, asset=args.asset,
                    template=args.invariant_template,
                    invariant_body=args.invariant_body,
                    test_name=generated_test,
                    invariant_name=args.invariant_name or generated_test)
                outcome = run_generated_invariant(
                    generated, compatibility=_closure_record(args.compatibility),
                    target_component=(args.target_component or chosen.name),
                    repository=args.repository, commit=args.commit,
                    timeout=args.timeout, runner=None)
                return _closure_payload(args, {"generated": generated.to_dict(),
                                               "run": outcome.as_dict()})
            if args.auto:
                from .pocgen import execute_source_poc, render_source_poc
                chosen = (surfaces.get(args.contract) if args.contract
                          else next(iter(surfaces.values()), None))
                if chosen is None:
                    raise ValueError("contract not found")
                helpers = []
                for item in args.helper or []:
                    name, _, raw = item.partition("=")
                    helpers.append((name, json.loads(raw or "[]")))
                candidate = render_source_poc(
                    files, chosen.name, chosen.path, _closure_steps(args.steps),
                    args.invariant,
                    constructor_args=(json.loads(args.constructor_args)
                                      if args.constructor_args else None),
                    deployed_address=args.deployed_address, proxy=args.proxy,
                    helper_deployments=tuple(helpers))
                outcome = execute_source_poc(
                    candidate, compatibility=_closure_record(args.compatibility),
                    target_component=(args.target_component or chosen.name),
                    repository=args.repository, commit=args.commit,
                    fork_url=args.fork_url, fork_block=args.fork_block)
                return _closure_payload(args, {"candidate": candidate.to_dict(),
                                               "run": outcome.as_dict()})
            if not args.test:
                raise ValueError("--test is required unless --auto is set")
            test_source = Path(args.test).read_text(encoding="utf-8")
            result = run_foundry_test(
                files, test_source, compatibility=_closure_record(args.compatibility),
                target_component=(args.target_component
                                  or Path(args.source).stem or "source"),
                repository=args.repository, commit=args.commit,
                test_name=args.test_name, fork_url=args.fork_url,
                fork_block=args.fork_block)
            return _closure_payload(args, result.to_dict())

        if kind == "scenario":
            from .fork_scenario import (
                run_fork_scenario, scenario_from_dict, scenario_to_dict,
            )
            raw = json.loads(Path(args.scenario).read_text(encoding="utf-8"))
            scenario = scenario_from_dict(raw)
            outcome = run_fork_scenario(
                scenario,
                compatibility=_closure_record(args.compatibility),
                target_component=args.target_component or scenario.name,
                repository=args.repository,
                commit=args.commit,
                rpc_url=args.rpc,
                block=args.block,
                timeout=args.timeout,
            )
            return _closure_payload(args, {
                "scenario": scenario_to_dict(scenario),
                "run": outcome.as_dict(),
            })

        if kind == "market":
            from .value.market import (
                BundleAuction, ConstantProductPool, LendingCurve, Level, OrderBook,
                V3MultiPool, V3Pool, V3Range, simulate_orderbook_sandwich,
                simulate_sandwich, simulate_v3_multi_sandwich,
                simulate_v3_sandwich,
            )
            if args.model == "orderflow":
                from .value.orderflow import (
                    OrderFlowAuction, bids_from_single, parse_bids,
                )
                bids = (parse_bids(args.competitor_bids)
                        if args.competitor_bids
                        else bids_from_single(args.competitor_bid,
                                              args.competitor_count))
                auction = OrderFlowAuction(
                    gross_wei=args.gross, our_bid_wei=args.bribe,
                    gas_wei=args.gas, failed_tx_cost_wei=args.failed_tx_cost,
                    capital_cost_wei=args.capital_cost,
                    competitor_bids_wei=bids,
                    inclusion_probability_bps=args.inclusion_bps)
                return _closure_payload(args, auction.to_dict())
            if args.model == "cp":
                if not args.pool_in or not args.pool_out or not args.victim:
                    raise ValueError("--model cp needs --pool-in, --pool-out and --victim")
                pool = ConstantProductPool(args.pool_in, args.pool_out, args.fee_bps)
                result = simulate_sandwich(pool, victim_amount_in=args.victim,
                                           attacker_amount_in=args.attacker)
                return _closure_payload(args, result.to_dict())
            if args.model == "orderbook":
                asks = [Level(int(p), int(s)) for p, s in json.loads(args.asks or "[]")]
                bids = [Level(int(p), int(s)) for p, s in json.loads(args.bids or "[]")]
                result = simulate_orderbook_sandwich(
                    OrderBook(asks, bids), victim_amount_in=args.victim,
                    attacker_amount_in=args.attacker)
                return _closure_payload(args, result.to_dict())
            if args.model == "lending":
                result = LendingCurve(args.total_supply, args.total_borrow,
                                      args.base_rate_bps, args.slope_bps)
                return _closure_payload(args, result.to_dict())
            if args.model == "v3":
                if not args.sqrt_price or not args.liquidity or not args.victim:
                    raise ValueError("--model v3 needs --sqrt-price, --liquidity and --victim")
                pool = V3Pool(args.sqrt_price, args.liquidity, args.fee_pips,
                              args.sqrt_lower or 1,
                              args.sqrt_upper or ((1 << 160) - 1))
                result = simulate_v3_sandwich(
                    pool, args.direction, victim_amount_in=args.victim,
                    attacker_amount_in=args.attacker)
                return _closure_payload(args, result.to_dict())
            if args.model == "v3-multi":
                if not args.sqrt_price or not args.victim or not args.range:
                    raise ValueError("--model v3-multi needs --sqrt-price, --range and --victim")
                ranges = []
                for item in args.range:
                    parts = item.split(":")
                    if len(parts) != 3:
                        raise ValueError("--range must be LOWER:UPPER:LIQUIDITY")
                    ranges.append(V3Range(int(parts[0]), int(parts[1]), int(parts[2])))
                pool = V3MultiPool(args.sqrt_price, tuple(ranges), args.fee_pips)
                result = simulate_v3_multi_sandwich(
                    pool, args.direction, victim_amount_in=args.victim,
                    attacker_amount_in=args.attacker)
                return _closure_payload(args, result.to_dict())
            if args.model == "live-v3":
                from .deployed import RpcUnavailable
                from .value.live_v3 import (
                    BPS as _LIVE_BPS, fetch_live_v3_pool, live_v3_sandwich,
                    price_live_v3_sandwich, search_live_v3_sandwich,
                )
                if not args.pair or not args.pair[0]:
                    raise ValueError("--model live-v3 needs --pair ADDRESS[:LABEL]")
                if not args.rpc:
                    return _closure_payload(args, {
                        "status": "UNAVAILABLE",
                        "reason": "no RPC endpoint was supplied",
                        "note": "live-v3 reads slot0, liquidity and the tick bitmap",
                    })
                address, _, label = args.pair[0].partition(":")
                try:
                    pool = fetch_live_v3_pool(
                        args.rpc, address, block=args.block,
                        max_words=args.max_words, label=label)
                except RpcUnavailable as exc:
                    return _closure_payload(args, {
                        "status": "UNAVAILABLE", "address": address,
                        "reason": f"RPC unavailable: {exc}",
                    })
                payload = pool.to_dict()
                cost_kwargs = {
                    "gas_units": args.gas_units,
                    "gas_price_wei": args.gas_price_wei,
                    "bribe_bps": args.bribe_bps,
                    "inclusion_bps": args.inclusion_bps,
                    "failed_tx_cost_profit_token": args.failed_tx_cost,
                    "capital_cost_profit_token": args.capital_cost,
                    "competitor_bid_profit_token": args.competitor_bid,
                }
                if args.gas_cost is not None:
                    cost_kwargs["gas_cost_profit_token"] = args.gas_cost
                if args.native_price:
                    try:
                        cost_kwargs["native_price"] = Decimal(args.native_price)
                    except InvalidOperation as exc:
                        raise ValueError(f"--native-price is not a number: {exc}") from exc
                costs_supplied = bool(
                    args.gas_units or args.gas_price_wei or args.bribe_bps
                    or args.inclusion_bps != _LIVE_BPS
                    or args.gas_cost is not None or args.native_price
                    or args.failed_tx_cost or args.capital_cost
                    or args.competitor_bid)
                if args.optimize:
                    if not args.victim:
                        payload["sandwich_error"] = "--optimize needs --victim"
                    else:
                        try:
                            search = search_live_v3_sandwich(
                                pool, args.direction,
                                victim_amount_in=args.victim, **cost_kwargs)
                            payload["sandwich_search"] = search.to_dict()
                            if search.best:
                                payload["sandwich"] = search.best.to_dict()
                                if args.fork_validate:
                                    from .value.live_v3_fork import (
                                        DEFAULT_ROUTER, run_live_v3_fork_validation,
                                    )
                                    payload["fork_validation"] = (
                                        run_live_v3_fork_validation(
                                            pool, args.direction, rpc_url=args.rpc,
                                            victim_amount_in=args.victim,
                                            attacker_amount_in=search.best.attacker_in,
                                            expected=search.best,
                                            router=args.router or DEFAULT_ROUTER,
                                            balance_slot=args.balance_slot,
                                            tolerance_bps=args.fork_tolerance_bps,
                                        ).to_dict())
                        except ValueError as exc:
                            payload["sandwich_error"] = str(exc)
                elif args.victim and args.attacker:
                    try:
                        result = live_v3_sandwich(
                            pool, args.direction, victim_amount_in=args.victim,
                            attacker_amount_in=args.attacker)
                        payload["sandwich"] = result.to_dict()
                        if costs_supplied:
                            payload["economics"] = price_live_v3_sandwich(
                                result, pool, args.direction, **cost_kwargs).to_dict()
                        if args.fork_validate:
                            from .value.live_v3_fork import (
                                DEFAULT_ROUTER, run_live_v3_fork_validation,
                            )
                            payload["fork_validation"] = (
                                run_live_v3_fork_validation(
                                    pool, args.direction, rpc_url=args.rpc,
                                    victim_amount_in=args.victim,
                                    attacker_amount_in=args.attacker,
                                    expected=result,
                                    router=args.router or DEFAULT_ROUTER,
                                    balance_slot=args.balance_slot,
                                    tolerance_bps=args.fork_tolerance_bps,
                                ).to_dict())
                    except ValueError as exc:
                        payload["sandwich_error"] = str(exc)
                return _closure_payload(args, payload)
            if args.model == "live":
                from .value.live import fetch_live_market, live_sandwich
                pairs = []
                for item in args.pair:
                    parts = item.split(":")
                    if not parts or not parts[0]:
                        raise ValueError("--pair needs an address")
                    fee = int(parts[1]) if len(parts) > 1 and parts[1] else 30
                    label = parts[2] if len(parts) > 2 else parts[0]
                    pairs.append((parts[0], fee, label))
                amount = args.victim or args.attacker or 1
                report = fetch_live_market(args.rpc, pairs, amount_in=amount,
                                           block=args.block)
                payload = report.to_dict()
                if args.victim and args.attacker and report.pools:
                    payload["sandwich"] = live_sandwich(
                        report.pools[0], victim_amount_in=args.victim,
                        attacker_amount_in=args.attacker).to_dict()
                return _closure_payload(args, payload)
            result = BundleAuction(
                args.gross, args.gas, args.priority_fee, args.bribe,
                args.inclusion_bps, args.failed_tx_cost, args.capital_cost,
                args.competitor_bid, args.competitor_count)
            return _closure_payload(args, result.to_dict())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"closure {kind} failed: {exc}", file=sys.stderr)
        return 2
    print(f"unknown closure command {kind!r}", file=sys.stderr)
    return 2


def _portfolio_strategies() -> tuple[str, ...]:
    from .assurance.portfolio import PortfolioConfig

    return PortfolioConfig().strategies


def cmd_tactics(args: argparse.Namespace) -> int:
    """The learned tactic corpus: ingest, status, compose, match, explain."""
    from .tactics import TacticCorpus, compose, ingest, match_tree

    sub = getattr(args, "sub", "status")
    corpus = TacticCorpus.load(getattr(args, "corpus", None))
    cache_dir = getattr(args, "cache", "") or str(corpus.path.parent / "cache")

    def emit(payload: dict) -> int:
        if getattr(args, "json", False):
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(json.dumps(payload, indent=2))
        return 0

    if sub == "status":
        payload = corpus.summary()
        payload["gaps"] = [dict(g) for g in corpus.gaps()][:20]
        payload["executed"] = list(corpus.executions)[-20:]
        payload["executed_edges"] = [
            {"first": e["first"], "second": e["second"],
             "support": int(e.get("support", 1))}
            for e in corpus.executed_edges().values()]
        return emit(payload)

    if sub == "ingest":
        report = ingest(cache_dir=cache_dir, offline=getattr(args, "offline", False),
                        limit=getattr(args, "limit", None))
        edges = corpus.observe(report.observations)
        merged = corpus.merge(report.tactics)
        if report.tactics or edges:
            corpus.save()
        payload = {
            "feeds": report.to_dict(),
            "merge": merged.to_dict(),
            "edges": {"changed": edges, "supported": len(corpus.observed_edges())},
            "corpus": corpus.summary(),
        }
        emit(payload)
        if report.unavailable:
            print(f"SOURCE_UNAVAILABLE: {', '.join(r.feed for r in report.unavailable)}",
                  file=sys.stderr)
            return 2
        return 0

    if sub == "compose":
        composed = compose(corpus, max_chains=getattr(args, "max_chains", 40))
        merged = corpus.merge(composed)
        if getattr(args, "save", False) and composed:
            corpus.save()
        return emit({
            "composed": [t.to_dict() for t in composed],
            "merge": merged.to_dict(),
            "note": ("a composed tactic is PROPOSED: it applies only when both "
                     "mechanisms' fingerprints appear, and it is a lead until a "
                     "witness certifies it"),
        })

    if sub == "match":
        composed = compose(corpus) if getattr(args, "with_composed", True) else ()
        matches = match_tree(list(corpus.usable()) + list(composed), args.source)
        return emit({
            "source": args.source,
            "corpus_usable": len(corpus.usable()),
            "composed": len(composed),
            "matches": [m.to_dict() for m in matches],
            "note": "a match is a lead: it says what to probe, not what is true",
        })

    if sub == "gaps":
        from .tactics.compose import MODELLED, nearest_category

        rows = []
        for gap in corpus.gaps():
            tactic = next((t for t in corpus.tactics if t.id == gap["id"]), None)
            row = dict(gap)
            if tactic is not None:
                row["name"] = tactic.name
                row["mechanism"] = tactic.mechanism[:200]
                row["nearest"] = [{"category": c, "shared_words": n}
                                  for c, n in nearest_category(tactic)]
                row["needs"] = (
                    "a model for this mechanism, or a write-up that names a class "
                    "the engine already models"
                )
            rows.append(row)
        return emit({
            "corpus": str(corpus.path),
            "modelled_classes": list(MODELLED),
            "gaps": rows,
            "note": ("a gap is a mechanism the engine cannot execute: naming the "
                     "nearest modelled class is a lead for the next model, never a "
                     "classification"),
        })

    if sub == "edges":
        from .tactics.compose import class_pairs

        return emit({
            "corpus": str(corpus.path),
            "edges": {k: corpus.edges[k] for k in sorted(corpus.edges)},
            "supported": len(corpus.observed_edges(
                min_support=getattr(args, "min_support", 2))),
            "pairs": [{"first": f, "second": t, "origin": o, "support": n}
                      for f, t, o, n in class_pairs(
                          corpus, min_support=getattr(args, "min_support", 2))],
            "note": ("an observed edge is two modelled classes named in the same "
                     "public document; support counts distinct documents"),
        })

    if sub == "explain":
        tactic = next((t for t in corpus.tactics if t.id == args.id), None)
        if tactic is None:
            print(f"no tactic {args.id!r} in {corpus.path}", file=sys.stderr)
            return 2
        return emit(tactic.to_dict())

    print("usage: blackheart tactics {status,ingest,compose,match,gaps,edges,explain}",
          file=sys.stderr)
    return 2


def cmd_solve(args: argparse.Namespace) -> int:
    """Plan backwards from a refused guard, and certify the plan it produces."""
    from .pipeline import PipelineConfig, run_source_pipeline

    result = run_source_pipeline(PipelineConfig(
        source_path=args.source,
        contract_name=args.contract or "",
        protocol=args.protocol,
        auto_install=getattr(args, "auto_install", None),
        max_depth=args.certify_depth,
        plan=True,
        plan_goals=tuple(args.goal or ()),
        plan_depth=args.depth,
        plan_attempts=args.attempts,
        plan_time_budget=args.budget,
        # ``--budget`` bounds the whole run, not only the planner: the
        # pipeline's own bounded-negative fallback runs before the plan, and a
        # planner budget that leaves the search unbounded is a lie about a
        # bound.
        time_budget=float(args.budget or 0),
        write_finding=False,
    ))
    plan = result.plan or {}
    payload = {"status": result.status, "plan": plan,
               "invariant_id": result.invariant_id,
               "witness": plan.get("witness", []),
               "stages": [s.to_dict() for s in result.stages]}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, default=str))
    else:
        if not plan:
            print("no plan was attempted")
        elif plan.get("proven"):
            print(f"CERTIFIED {plan['invariant']} -- {plan['reason']}")
            for note in plan.get("bound", {}).get("assumptions", []):
                print(f"  assumption: {note}")
            for i, step in enumerate(plan.get("witness", [])):
                params = ", ".join(f"{k}={v!r}" for k, v in step["params"].items())
                print(f"  {i + 1}. {step['actor']} {step['action']}({params})")
        else:
            print(f"NO PLAN -- {plan.get('reason', '')}")
            for diag in plan.get("diagnostics", []):
                if diag.get("calldata_gap"):
                    print(f"  wall: {diag['calldata_gap']}")
            # A miss must name the wall: which goal refused, on what, and which
            # operations that would write it refuse in turn. Without this the
            # operator sees "no plan" and cannot tell a model gap from a bound.
            for diag in plan.get("diagnostics", [])[:6]:
                print(f"  goal {diag.get('goal')}: {diag.get('refused')}")
                for flipper in diag.get("flippers_refuse", [])[:6]:
                    print(f"    flipper {flipper['op']}: {flipper['refused']}")
    # A certified plan is a witness the run priced and verified; an unproven one
    # is a bounded miss and exits 2, exactly like a pursuit residual.
    return 0 if plan.get("proven") else 2


def cmd_pursue(args: argparse.Namespace) -> int:
    """Work a target until it is reproduced, or name what is still unseen."""
    from .pursuit import pursue

    result = pursue(
        args.source, contract=args.contract or "",
        control_source=args.control_source or "",
        control_contract=args.control_contract or "",
        rounds=args.rounds, depth=args.depth, budget_seconds=args.budget_seconds,
        learn=args.learn, cache_dir=args.cache or "", offline=args.offline,
        poc=args.poc, protocol=args.protocol, time_budget=args.time_budget,
        in_scope=args.in_scope, scope_reference=args.scope_reference or "",
        authorized_by=args.authorized_by or "",
        require_independent_engine=args.require_independent_engine,
    )
    if args.out:
        Path(args.out).write_text(json.dumps(result.to_dict(), indent=2) + "\n",
                                  encoding="utf-8")
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        for row in result.rounds:
            print(f"round {row.index} depth={row.depth} {row.status} "
                  f"({row.seconds:.1f}s) {row.note}"[:160])
        print(result.line())
        if result.unmodelled_mechanisms:
            print(f"unmodelled mechanisms seen in this target: "
                  f"{len(result.unmodelled_mechanisms)}")
            for hit in result.unmodelled_mechanisms[:3]:
                print(f"  ! {hit['name']} (shared: {', '.join(hit['shared'][:4])})")
        for action in result.next_actions:
            print(f"  next [{action.cost}] {action.action}\n        because {action.why}")
    return 0 if result.status in ("REPRODUCED", "CERTIFIED_LEAD") else 1


def _patched_contract(derived, operation: str):
    """The surface whose body the rendered patch lands in.

    A composed target names its operation ``Contract.function``; the body lives
    in that contract's own surface, not in the composition.
    """
    target = getattr(derived, "target", None)
    owner = operation.rpartition(".")[0]
    contract = getattr(target, "contract", None)
    if owner and getattr(contract, "name", "") != owner:
        sub = (getattr(target, "targets", None) or {}).get(owner)
        if getattr(sub, "contract", None) is not None:
            return sub.contract
    if contract is None:
        raise ValueError(f"the model records no contract surface for {operation!r}")
    return contract


def cmd_patch(args: argparse.Namespace) -> int:
    """Derive the minimal control a certified witness implies, and prove it."""
    from .assurance.certify import CertifyConfig, certify
    from .ingest.source_model import derive_model_target, source_authority
    from .patch import control_for

    with source_authority():
        try:
            derived = derive_model_target(args.source, contract=args.contract or "")
        except Exception as exc:  # noqa: BLE001 - no model is a status, not a crash
            print(f"no model: {exc}")
            return 2
        cert = certify(derived.target, CertifyConfig(
            max_depth=args.depth, max_sequences=args.max_sequences))
        result = control_for(cert, derived.target, repository="blackheart")
        if result.proven and args.write_control:
            # The control the PoC runs is this tree, not a supplied twin: the
            # proven precondition is rendered into the target's own source.
            from .patch import render_control

            contract = _patched_contract(derived, result.patch.operation)
            try:
                result.source = render_control(
                    result.patch, contract, source_root=args.source,
                    out_dir=args.write_control)
            except (OSError, ValueError) as exc:
                result.status = "BLOCKED"
                result.reason = (f"the patch was proven on the model but could not "
                                 f"be rendered as source: {exc}")
        if result.patch is None and not cert.exhaustive:
            # A truncated search is not a target with no witness: the composed
            # alphabet needs a large budget, and saying "no witness" would read
            # as a negative it did not establish.
            result.reason = (f"{result.reason} -- the search was truncated "
                             f"({cert.truncated_reason or 'budget'}); raise "
                             f"--max-sequences to look further")
    if args.out:
        Path(args.out).write_text(json.dumps(result.to_dict(), indent=2) + "\n",
                                  encoding="utf-8")
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"{result.status}: {result.reason}")
        if result.patch is not None:
            rendered = (result.patch.condition
                        if result.patch.strategy == "debit-before-payout"
                        else f"require({result.patch.condition})")
            print(f"  {result.patch.operation}: {rendered}")
            print(f"  because {result.patch.detail}")
        if result.source is not None:
            print(f"  control source: {result.source.path}:{result.source.line} "
                  f"({result.source.statement})")
            if args.write_control:
                print(f"  control tree: {args.write_control}")
        print(f"  witness invariant: {result.invariant or '(none)'}")
    return {"PROVEN": 0, "BLOCKED": 2}.get(result.status, 1)


def cmd_improve(args: argparse.Namespace) -> int:
    """Dispatch the ranked capability upgrades; every branch is a real call."""
    from . import improve
    sub = getattr(args, "improve_sub", "")

    def emit(payload: dict) -> int:
        if getattr(args, "json", False):
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(improve.render() if sub == "status" else json.dumps(payload, indent=2))
        return 0

    if sub == "status":
        return emit(improve.status())

    if sub == "learn":
        from .learning.strategy import (
            DEFAULT_MODEL_PATH,
            Outcome,
            learn,
            load_model,
            ranking_report,
            save_model,
        )

        model = load_model(args.model)
        outcomes: list[Outcome] = []
        for record in args.record or []:
            data = json.loads(Path(record).read_text(encoding="utf-8"))
            items = data.get("outcomes") if isinstance(data, dict) else data
            if isinstance(data, dict) and items is None:
                items = [dict(stage, found=bool(stage.get("invariants_found")))
                         for stage in data.get("stages") or []]
            for item in items or []:
                if isinstance(item, dict) and item.get("strategy"):
                    outcomes.append(Outcome.from_dict(item))
        model = learn(outcomes, prior=model)
        payload = ranking_report(model, _portfolio_strategies())
        payload["model"] = model.to_dict()
        payload["observations_added"] = len(outcomes)
        if args.out:
            save_model(args.out, model)
            payload["saved_to"] = args.out
        elif args.persist:
            save_model(DEFAULT_MODEL_PATH, model)
            payload["saved_to"] = DEFAULT_MODEL_PATH
        return emit(payload)

    if sub == "cycle":
        from .learning.cycle import cycle_report, run_cycle

        result = run_cycle(
            args.target, model_path=args.model, depth=args.depth,
            max_sequences=args.max_sequences, rounds=args.rounds,
            seed=args.seed, persist=not args.no_persist,
        )
        payload = cycle_report(result)
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2, sort_keys=True),
                                      encoding="utf-8")
        return emit(payload)

    if sub == "execution":
        from .improve.execution import compile_and_model
        from .toolchain.enforce import load_record
        record = load_record(args.compatibility)
        result = compile_and_model(
            args.root, compatibility=record,
            target_component=args.target_component,
            repository=args.repository, commit=args.commit,
            contract=args.contract, timeout=args.timeout,
        )
        return emit(result.to_dict())

    if sub == "model-coverage":
        from .improve.model_coverage import audit_source
        results = audit_source(args.path)
        payload = {"contracts": [r.to_dict() for r in results]}
        return emit(payload)

    if sub == "closed":
        from .improve.closed import analyze_closed
        witness = None
        if args.witness:
            witness = json.loads(Path(args.witness).read_text(encoding="utf-8"))
        decompiled = (Path(args.decompiled).read_text(encoding="utf-8")
                      if args.decompiled else "")
        result = analyze_closed(
            Path(args.runtime).read_text(encoding="utf-8").strip(),
            decompiled_text=decompiled, witness=witness,
        )
        return emit(result.to_dict())

    if sub == "invariants":
        from .improve.invariants import discover_invariants
        return emit(discover_invariants(args.paths).to_dict())

    if sub == "market":
        from .improve.competition import Searcher, simulate_race
        searchers = []
        for raw in args.searcher:
            parts = raw.split(":")
            if len(parts) not in (2, 3):
                print("--searcher must be name:bid_wei[:latency_ms]", file=sys.stderr)
                return 2
            searchers.append(Searcher(
                parts[0], int(parts[1]), int(parts[2]) if len(parts) == 3 else 0))
        result = simulate_race(
            searchers, victim_value_wei=args.victim_value,
            block_time_ms=args.block_time, our_name=args.our_name,
        )
        return emit(result.to_dict())

    if sub == "crosschain":
        from .improve.crosschain import (
            BridgeMessage, BridgeReplayModel, OracleReading, oracle_status,
        )
        if args.oracle_price is not None:
            status = oracle_status(
                OracleReading(args.oracle_price, args.oracle_updated_at),
                now=args.now, heartbeat=args.heartbeat,
                reference_price=args.reference_price,
                max_deviation_bps=args.max_deviation_bps,
            )
            return emit(status.to_dict())
        model = BridgeReplayModel(
            args.dest_chain, frozenset(args.source_chain),
            frozenset(args.sender) if args.sender else frozenset(),
        )
        message = BridgeMessage(
            args.message_source, args.message_dest, args.message_sender,
            args.nonce, args.payload_hash,
        )
        return emit(model.process(message, authenticated=not args.unauthenticated).to_dict())

    if sub == "bounty":
        from .bounty import CandidateRecord, ProgramPolicy
        from .improve.bounty_package import package_from_policy
        from .models import Finding
        finding = Finding.from_dict(json.loads(
            Path(args.finding).read_text(encoding="utf-8")))
        policy = ProgramPolicy.from_dict(json.loads(
            Path(args.policy).read_text(encoding="utf-8")))
        candidate = (CandidateRecord.from_dict(json.loads(
            Path(args.candidate).read_text(encoding="utf-8")))
            if args.candidate else None)
        return emit(package_from_policy(
            finding, policy, candidate=candidate).to_dict())

    if sub == "review":
        from .providers.router import ModelRouter, resolve_reviewer_model
        from .improve.review_gate import gate_review
        router = ModelRouter.from_env()
        reviewer = resolve_reviewer_model(
            router, primary=args.primary, probe=args.probe,
            timeout=int(getattr(args, "probe_timeout", 0) or 0))
        return emit(gate_review(
            reviewer, require_independent=not args.allow_same_model).to_dict())

    if sub == "scale":
        from .improve.scale import batch_ingest
        results = batch_ingest(args.paths, workers=args.workers)
        return emit({"paths": [r.to_dict() for r in results]})

    if sub == "continuous":
        from .improve.continuous import run_continuous
        from .watch import CycleConfig
        config = CycleConfig(
            state_dir=args.state, out_dir=args.out,
            registry_path=args.registry, targets=tuple(args.target or ()),
            dry_run=True,
        )
        result = run_continuous(
            config, enqueue=lambda lead: lead, dry_run=True,
            fetcher=None, github=None, rpc=None, source=None,
        )
        return emit(result.to_dict())

    print(f"unknown improve command: {sub}", file=sys.stderr)
    return 2


def cmd_chain_matrix(args: argparse.Namespace) -> int:
    """Chain-specific primitives and the compound with a value-moving class."""
    from .chains.matrix import render, scan_chains, to_json

    if not Path(args.root).exists():
        print(f"no such path: {args.root}", file=sys.stderr)
        return 2
    report = scan_chains(args.root)
    print(to_json(report) if args.json else render(report))
    return 0


def cmd_pqc(args: argparse.Namespace) -> int:
    """PQ misuse models, or the migration-code reviewer over real source."""
    if args.pqc_command == "models":
        from .invariants.registry import TARGET_SPECS

        specs = [s for s in TARGET_SPECS if s.name.startswith("pq-")]
        for spec in specs:
            print(f"  {'guarded' if spec.guarded else 'vulnerable':10} "
                  f"{spec.kind:18} {spec.name}")
        print(f"\n{len(specs)} executable PQ model(s), each a vulnerable/guarded pair.")
        return 0

    from .pqc.migration import render, scan_migration, to_json

    if not Path(args.root).exists():
        print(f"no such path: {args.root}", file=sys.stderr)
        return 2
    report = scan_migration(args.root)
    print(to_json(report) if args.json else render(report))
    return 0


def cmd_logic_review(args: argparse.Namespace) -> int:
    """Oracle-free logic review: a model proposes falsifiable leads from source."""
    from .review.logic import render, review_logic, to_json

    if not Path(args.root).exists():
        print(f"no such path: {args.root}", file=sys.stderr)
        return 2
    router = None
    if not args.no_model:
        from .providers.router import build_router

        candidate = build_router()
        router = candidate if candidate.available() else None
    data_class = "PUBLIC" if args.public_source else "INTERNAL"
    report = review_logic(args.root, router=router, max_files=args.max_files,
                          data_class=data_class)
    print(to_json(report) if args.json else render(report))
    return 0


def _corpus_readable(path: str) -> bool:
    """A corpus that cannot be parsed is an error, not an empty corpus.

    ``TacticCorpus.load`` treats a damaged file as absent so an ordinary run
    still works; a plan that silently loses every learned lesson is worse than a
    refusal, so the CLI refuses here and says why.
    """
    file = Path(path).expanduser()
    if not file.exists():
        return True
    try:
        json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"CORPUS_UNREADABLE: {file}: {exc}", file=sys.stderr)
        return False
    return True


def cmd_formulate(args: argparse.Namespace) -> int:
    """Derive how a codebase can be exploited, from the codebase itself."""
    from .formulate import FALSIFIED, formulate

    compatibility = None
    if getattr(args, "compatibility", ""):
        from .scope import load_record

        compatibility = load_record(args.compatibility)
    report = formulate(source=args.source, contract=args.contract or "",
                       depth=args.depth, budget=args.budget,
                       flash_depth=args.flash_depth,
                       widen=getattr(args, "widen", 1),
                       compatibility=compatibility)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else report.render())
    if report.status == FALSIFIED:
        return 0
    if report.tier != "EXECUTABLE" or report.untestable:
        return 2
    return 1


def cmd_poison(args: argparse.Namespace) -> int:
    """Generate a diverse portfolio of attack artifacts for one target."""
    from .poison import poison

    compatibility = None
    if getattr(args, "compatibility", ""):
        from .toolchain.enforce import load_record

        compatibility = load_record(args.compatibility)
    result = poison(args.source, contract=args.contract or "",
                    out=getattr(args, "out", "") or "",
                    depth=args.depth, budget=args.budget,
                    max_failures=getattr(args, "failures", 1),
                    execute=getattr(args, "execute", False),
                    compatibility=compatibility,
                    repository=getattr(args, "repository", "") or "",
                    commit=getattr(args, "commit", "") or "",
                    control_source=getattr(args, "control_source", "") or "")
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else result.render())
    if result.execution:
        if result.execution.get("reproduced"):
            return 0
        status = result.execution.get("status")
        if status in ("BLOCKED", "UNAVAILABLE", "UNEXECUTABLE", "INCOMPLETE",
                      "UNMODELLED", "COMPILE_FAILED", "NO_WITNESS", "ERROR",
                      "SKIPPED"):
            return 2
        if status in ("FAIL", "NOT_REPRODUCED", "CONTROL_ALSO_VULNERABLE",
                      "CONTROL_UNSOUND", "REPRODUCED_UNCONTROLLED", "UNSUPPORTED"):
            return 1
        # A target run with no guarded twin (e.g. REPRODUCED without a control).
        if status in ("REPRODUCED", "PASS"):
            return 1
    if result.verdict == "CERTIFIED_LEAD":
        return 0
    if result.tier == "BLIND":
        return 2
    return 1


def cmd_aede(args: argparse.Namespace) -> int:
    """Run the whole automatic research loop over one codebase, or the benchmark."""
    if getattr(args, "bench", False):
        from .aede.bench import bench_aede

        report = bench_aede(depth=args.depth, budget=args.budget)
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
              if args.json else report.render())
        clean = report.false_positives == 0 and report.detected == len(report.broken)
        return 0 if clean else 1
    from .aede import FALSIFIED, run_aede

    result = run_aede(args.source, contract=args.contract or "", depth=args.depth,
                      budget=args.budget, refine=not args.no_refine,
                      install_tools=getattr(args, "install_tools", False))
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else result.render())
    if result.verdict == FALSIFIED:
        return 0
    if result.verdict in ("BLIND", "LEADS_ONLY", "INCOMPLETE"):
        return 2
    return 1


def cmd_flash(args: argparse.Namespace) -> int:
    """Fund the actor and see what the actor's own bundle can take."""
    from .value.flash import PROFITABLE, INCOMPLETE, UNMODELLED, flash_bundles, render
    from .invariants.registry import make_target

    target = None
    if args.target:
        try:
            target = make_target(args.target)
        except KeyError as exc:
            print(str(exc))
            return 2
    elif args.source:
        from .ingest.source_model import derive_model_target
        try:
            target = derive_model_target(args.source, contract=args.contract).target
        except Exception as exc:
            print(f"no model could be derived: {exc}")
            return 2
    else:
        print("flash needs --target NAME or --source PATH")
        return 2
    report = flash_bundles(target, actor=args.actor, depth=args.depth,
                           fee_bps=args.fee_bps, budget=args.budget)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else render(report))
    if report.status in (UNMODELLED, INCOMPLETE):
        return 2
    return 0 if report.status == PROFITABLE else 1


def _load_assumption_target(name: str, source: str, contract: str):
    """A target from a registered name or a local source tree/file (composed)."""
    if name:
        from .invariants.registry import make_target

        return make_target(name)
    from pathlib import Path

    from .ingest.protocol import build_protocol
    from .ingest.solidity import scan_source

    root = Path(source)
    if not root.exists():
        raise SystemExit(f"assumption: source {source!r} does not exist")
    files = ([root] if root.is_file() else sorted(root.rglob("*.sol")))
    surfaces: dict = {}
    for path in files:
        try:
            for surface in scan_source(path.read_text(encoding="utf-8", errors="replace"),
                                       str(path)):
                surfaces[surface.name] = surface
        except OSError:
            continue
    if not surfaces:
        raise SystemExit(f"assumption: no Solidity contracts found under {source!r}")
    roots = (contract,) if contract else tuple(surfaces)
    target, _ = build_protocol(surfaces, infer_links=True, roots=roots)
    return target


def cmd_assumption(args: argparse.Namespace) -> int:
    """Falsify the environmental assumptions a protocol relies on."""
    import json

    from .assumption import ASSUMPTIONS, VARIANTS, render, screen

    sub = getattr(args, "assumption_cmd", "") or "list"
    if sub == "list":
        rows = [{"poison": pid, "assumption": ASSUMPTIONS.get(pid, "")}
                for pid in VARIANTS]
        if getattr(args, "json", False):
            print(json.dumps(rows, indent=2, sort_keys=True))
        else:
            for row in rows:
                print(f"{row['poison']:20} {row['assumption']}")
        return 0

    target = _load_assumption_target(args.target or "", args.source or "",
                                     args.contract or "")
    control = None
    if (args.control or args.control_source):
        control = _load_assumption_target(args.control or "", args.control_source or "",
                                          args.control_contract or "")
    report = screen(target, control=control, poison=args.poison,
                    depth=args.depth, sequences=args.budget,
                    relations=args.relations)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else render(report))
    if report.validated:
        return 0
    if all(row.verdict == "INAPPLICABLE" for row in report.rows):
        return 2
    return 1


def cmd_vfmath(args: argparse.Namespace) -> int:
    """Falsify the arithmetic of a contract's value map against a control twin."""
    import json

    from .vfmath import DEFAULT_GRID, render, screen

    target = _load_assumption_target(args.target or "", args.source or "",
                                     args.contract or "")
    control = None
    if (args.control or args.control_source):
        control = _load_assumption_target(args.control or "", args.control_source or "",
                                          args.control_contract or "")
    grid = DEFAULT_GRID
    if getattr(args, "grid", ""):
        try:
            grid = tuple(int(part) for part in args.grid.split(",") if part.strip())
        except ValueError:
            print("vfmath: --grid must be comma-separated integers")
            return 2
    report = screen(target, op=args.op, param=args.param, output=args.output,
                    control=control, actor=args.actor, grid=grid)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else render(report))
    if report.validated:
        return 0
    if all(row.verdict == "UNEVALUABLE" for row in report.rows):
        return 2
    return 1


def cmd_unnamed(args: argparse.Namespace) -> int:
    """Derive what the code does not name: a relation, its oracle, its verdict."""
    from .relations import investigate, render_unnamed
    from .invariants.registry import make_target

    target = control = None
    if args.pair:
        from .relations.discover import _pair_members
        try:
            vuln, guarded = _pair_members(args.pair)
        except KeyError as exc:
            print(str(exc))
            return 2
        target, control = make_target(vuln), make_target(guarded)
    elif args.target:
        try:
            target = make_target(args.target)
        except KeyError as exc:
            print(str(exc))
            return 2
    elif not args.source:
        print("unnamed needs --source PATH, --target NAME or --pair KIND")
        return 2
    if args.control_source:
        from .ingest.source_model import derive_model_target
        try:
            control = derive_model_target(args.control_source,
                                          contract=args.contract).target
        except Exception as exc:
            print(f"the control model could not be derived: {exc}")
            return 2
    report = investigate(path=args.source, contract=args.contract,
                         target=target, control=control,
                         depth=args.depth, budget=args.budget, peers=args.peers,
                         provision=args.provision, cap=args.max_relations)
    if getattr(args, "execute", False):
        if not args.source:
            print("--execute needs --source PATH (the real source to replay on)")
            return 2
        from .relations.execute import execute_relations
        report = execute_relations(report, source=args.source,
                                   control_source=args.control_source,
                                   contract=args.contract)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else render_unnamed(report))
    if args.record:
        from .findings import FindingRepository
        from .relations.unnamed import to_finding_records
        repo = FindingRepository(args.record)
        for record in to_finding_records(report):
            repo.save(record)
        print(f"recorded {len(to_finding_records(report))} lead(s) in {args.record}")
    if getattr(args, "promote", ""):
        from .relations.promote import promote as promote_relations

        written = promote_relations(report, args.promote,
                                    target=getattr(report, "target", ""))
        print(f"promoted {len(written)} UNNAMED relation(s) as a class record + "
              f"failing-first scaffold in {args.promote} "
              "(a plan; a model is registered by a human, never generated)")
    unverified_gap = [v for v in report.unverified if v.execution != "BOUND"]
    if args.fail_on_gap and (not report.model_complete or report.truncated
                             or unverified_gap):
        return 2
    broken = [v for v in report.verdicts if v.status != "HOLDS"]
    if getattr(args, "execute", False):
        if report.verdict in ("BLIND", "INCOMPLETE"):
            return 2
        if not broken:
            return 1
        if all(v.execution == "BOUND" for v in broken):
            return 0
        if any(v.execution in ("UNEXECUTABLE", "UNAVAILABLE", "INCOMPLETE")
               for v in broken):
            return 2
        return 1
    if report.verdict == "UNNAMED_RELATION_BROKEN":
        return 0
    if report.verdict in ("BLIND", "INCOMPLETE"):
        return 2
    return 1


def cmd_relations(args: argparse.Namespace) -> int:
    """Derive a target's own state algebra and falsify it.

    Exit 0 when a relation is VALIDATED by the control, 1 when the search broke
    nothing (a bounded miss, never a clean target), 2 when nothing could be
    generated or the arguments name nothing.
    """
    from .relations import discover, discover_pair, render
    from .invariants.registry import differential_pairs, make_target

    command = getattr(args, "relations_cmd", None)
    if command == "peers":
        from .relations.discover import discover_peers
        try:
            report = discover_peers(args.kind, max_depth=args.depth,
                                    max_states=args.budget)
        except KeyError as exc:
            print(str(exc))
            return 2
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
              if args.json else render(report))
        return 0 if report.divergent() else 1
    if command == "pairs":
        from .relations import PairReport
        pairs = differential_pairs()
        if args.limit:
            pairs = pairs[:args.limit]
        reports: list[PairReport] = []
        for vuln, _control in pairs:
            try:
                reports.append(discover_pair(vuln, max_depth=args.depth,
                                             max_states=args.budget))
            except Exception as exc:  # a pair that cannot be built is a gap
                reports.append(PairReport(kind="", vulnerable=vuln, control="",
                                          verdicts=[{"status": "ERROR",
                                                     "detail": str(exc)}]))
        total = sum(len(r.validated) for r in reports)
        beyond = sum(len(r.beyond_declared) for r in reports)
        if args.json:
            print(json.dumps({"pairs": [r.to_dict() for r in reports],
                              "validated": total, "beyond_declared": beyond},
                             indent=2, sort_keys=True, default=str))
        else:
            for report in reports:
                print(f"{report.vulnerable:<34} {len(report.validated):>2} validated "
                      f"({len(report.beyond_declared)} beyond declared)")
            print(f"{len(reports)} pair(s): {total} validated relation(s); "
                  f"{beyond} beyond the declared invariant set; "
                  "a bounded miss is not a clean target")
        return 0 if total else 1
    if command != "discover":
        print("usage: blackheart relations {discover,pairs}")
        return 2
    if args.pair:
        try:
            report = discover_pair(args.pair, max_depth=args.depth,
                                   max_states=args.budget, cap=args.cap)
        except KeyError as exc:
            print(str(exc))
            return 2
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
              if args.json else render(report))
        return 0 if report.validated else 1
    if args.source:
        from .ingest.source_model import derive_model_target
        try:
            derived = derive_model_target(args.source, contract=args.contract or "")
        except Exception as exc:
            print(f"the model could not be derived from {args.source}: {exc}")
            return 2
        target = derived.target
    elif args.target:
        try:
            target = make_target(args.target)
        except KeyError as exc:
            print(str(exc))
            return 2
    else:
        print("relations discover needs --target NAME, --source PATH or --pair KIND")
        return 2
    report = discover(target, max_depth=args.depth, max_states=args.budget,
                      cap=args.cap)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str)
          if args.json else render(report))
    if not report.generated:
        return 2
    return 1


def cmd_lessons(args: argparse.Namespace) -> int:
    """Stay on top: learn new lessons, digest code, formulate and exercise a plan."""
    from .lessons import (FeedRefused, backlog, digest, exercise, formulate,
                          merged_feeds, name_only, render_backlog,
                          render_digest, render_exercise, render_plan)
    from .lessons.certify import certify_plan, render as render_certify
    from .lessons.reach import STATUSES, reach, render as render_reach
    from .lessons.scaffold import scaffold, scaffolded_tactics, render as render_scaffold
    from .tactics import TacticCorpus, compose, ingest
    from .tactics.compose import MAX_MATCH_FILES

    sub = args.lessons_command
    corpus_path = getattr(args, "corpus", "") or ""
    if corpus_path and not _corpus_readable(corpus_path):
        return 2
    corpus = TacticCorpus.load(corpus_path or None)
    cache_dir = getattr(args, "cache", "") or str(corpus.path.parent / "cache")

    if sub == "sync":
        try:
            feeds = merged_feeds(tuple(getattr(args, "feed", []) or ()),
                                 getattr(args, "feeds_file", None) or None)
        except FeedRefused as exc:
            print(f"FEED_REFUSED: {exc}", file=sys.stderr)
            return 2
        report = ingest(feeds, cache_dir=cache_dir,
                        offline=getattr(args, "offline", False),
                        limit=getattr(args, "limit", None))
        edges = corpus.observe(report.observations)
        merged = corpus.merge(report.tactics)
        if report.tactics or edges:
            corpus.save()
        usable = [t for t in report.tactics if t.usable]
        unmapped = [t for t in report.tactics if not t.usable]
        payload = {
            "feeds": report.to_dict(),
            "merge": merged.to_dict(),
            "usable": [t.id for t in usable],
            "needs_a_model": [t.id for t in unmapped],
            "corpus": corpus.summary(),
            "note": ("a lesson with no modelled class is UNMAPPED: it is listed by "
                     "`blackheart lessons backlog`, never probed"),
        }
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            for result in report.results:
                print(f"  [{result.status:18}] {result.feed:24} {result.detail}")
            summary = corpus.summary()
            print(f"\nlessons: {len(report.tactics)} in this ingest, "
                  f"{len(usable)} usable, {len(unmapped)} need a model")
            print(f"corpus: {summary['total']} tactics, {summary['usable']} usable, "
                  f"{summary['gaps']} gaps")
        if report.unavailable:
            print(f"SOURCE_UNAVAILABLE: {', '.join(r.feed for r in report.unavailable)}",
                  file=sys.stderr)
            return 2
        return 0

    if sub == "daily":
        try:
            feeds = merged_feeds(tuple(getattr(args, "feed", []) or ()),
                                 getattr(args, "feeds_file", None) or None)
        except FeedRefused as exc:
            print(f"FEED_REFUSED: {exc}", file=sys.stderr)
            return 2
        from .lessons.daily import daily
        rep = daily(corpus, cache_dir=cache_dir, feeds=feeds,
                    offline=getattr(args, "offline", False),
                    limit=getattr(args, "limit", None))
        print(json.dumps(rep.to_dict(), indent=2, sort_keys=True)
              if args.json else rep.render())
        if rep.unavailable:
            print(f"SOURCE_UNAVAILABLE: {', '.join(rep.unavailable)}", file=sys.stderr)
            return 2
        return 0

    if sub == "incidents":
        from .lessons.incident_classes import HACKS_URL, read_ledger, render as render_incidents
        rep = read_ledger(getattr(args, "url", "") or HACKS_URL,
                          cache_dir=cache_dir,
                          offline=getattr(args, "offline", False))
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2, sort_keys=True))
        else:
            print(render_incidents(rep))
        if rep.unavailable:
            print(f"SOURCE_UNAVAILABLE: {rep.source}: {rep.unavailable}", file=sys.stderr)
            return 2
        if rep.unclassified:
            print("UNCLASSIFIED: the engine cannot place "
                  f"{len(rep.unclassified)} technique(s)", file=sys.stderr)
            return 2
        return 0

    if sub == "scaffold":
        result = scaffold(corpus, args.tactic, out=args.out, force=args.force)
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True)
              if args.json else render_scaffold(result))
        return 0 if result.status == "SCAFFOLDED" else 1

    if sub == "backlog":
        skip = scaffolded_tactics(args.scaffolded) if getattr(args, "scaffolded", "") else frozenset()
        tasks = backlog(corpus, scaffolded=skip)
        names = name_only(corpus)
        if args.write:
            Path(args.write).write_text(render_backlog(tasks, len(names)),
                                        encoding="utf-8")
        if args.json:
            print(json.dumps({"tasks": [task.to_dict() for task in tasks],
                              "name_only": list(names)}, indent=2, sort_keys=True))
        else:
            print(render_backlog(tasks, len(names)))
        return 0

    if not Path(args.root).exists():
        print(f"no such path: {args.root}", file=sys.stderr)
        return 2

    if sub == "digest":
        report = digest(args.root)
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True)
              if args.json else render_digest(report))
        return 0

    tactics = list(corpus.usable())
    if getattr(args, "with_composed", True):
        tactics += list(compose(corpus))
    plan = formulate(digest(args.root), tactics=tactics, corpus=corpus,
                     max_conjectures=args.max,
                     max_files=getattr(args, "max_files", 0) or MAX_MATCH_FILES)

    if sub == "reach":
        report = reach(plan, statuses=tuple(args.status) or STATUSES)
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True)
              if args.json else render_reach(report))
        return 0

    if sub == "certify":
        report = certify_plan(plan, depth=args.depth,
                              only_compounds=not args.all_origins)
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True)
              if args.json else render_certify(report))
        return 0
    runs = exercise(plan, runs=args.runs, steps=args.steps) if args.execute else []
    if args.json:
        payload = plan.to_dict()
        payload["model_runs"] = [run.to_dict() for run in runs]
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(render_plan(plan))
        if args.execute:
            print()
            print(render_exercise(runs))
    return 0


def _web_headers(values) -> dict:
    headers: dict = {}
    for item in values or []:
        if ":" not in item:
            raise ValueError(f"header {item!r} is not NAME:VALUE")
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def _web_noise(args) -> None:
    profile = getattr(args, "noise_profile", "")
    if profile:
        os.environ["BLACKHEART_NOISE_PROFILE"] = profile



def cmd_web_congruence(args: argparse.Namespace) -> int:
    """The authorization decision must not depend on how a request is spelled.

    Two relations, both falsified by execution rather than matched against a
    signature: *same-gate* (path, method and rewrite-header variants of one
    request must receive one decision) and *different-gate* (two identities must
    be separated on a private object). ``BYPASS`` and ``BOLA`` are leads, never
    findings; ``--record`` stores them through the one recorder the web layer
    uses, which applies the evidence gate.
    """
    from .evidence import EvidenceStore
    from .findings import FindingRepository
    from .models import AuthorizationRecord
    from .store_paths import evidence_root, findings_root
    from .web.congruence import AXES, Congruence, as_web_probe_result
    from .web.record import record_web_results

    try:
        with open(args.authorization, encoding="utf-8") as fh:
            record = AuthorizationRecord(**json.load(fh))
        headers = _web_headers(args.header)
        other_headers = _web_headers(args.other_header)
    except (OSError, TypeError, ValueError) as exc:
        print(f"web-congruence: {exc}", file=sys.stderr)
        return 2

    _web_noise(args)
    try:
        report = Congruence(
            record, args.url, allow_private=args.allow_private, timeout=args.timeout,
            headers=headers, marker=args.marker, other_headers=other_headers,
            axes=tuple(args.axes) if args.axes else AXES, replicate=args.replicate,
        ).run()
    except Exception as exc:  # noqa: BLE001
        print(f"web-congruence: {exc}", file=sys.stderr)
        return 2

    store = EvidenceStore(Path(args.evidence_dir or evidence_root()))
    evidence_ids: dict[int, str] = {}
    for result in report.results:
        ev = store.put_json(result.to_dict(), kind=f"web-congruence-{result.verdict}",
                            description=f"{result.verdict} for {result.variant}",
                            metadata={"media_type": "application/json"})
        evidence_ids[id(result)] = ev.evidence_id

    recorded = []
    if args.record:
        repo = FindingRepository(args.findings_dir or findings_root(), args.findings_name)
        adapted = [as_web_probe_result(r) for r in report.results]
        recorded = record_web_results(
            repo, adapted, target=args.url,
            evidence_ids={id(a): evidence_ids[id(r)]
                          for a, r in zip(adapted, report.results)},
            authorization=record.program, victim_path=args.victim_path,
            repro_command=" ".join(sys.argv))

    payload = {
        "url": args.url,
        "verdicts": report.counts(),
        "sent": report.sent,
        "leads": len(report.leads),
        "results": [r.to_dict() for r in report.results],
        "recorded": [o.to_dict() for o in recorded],
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"web-congruence: {args.url}  sent {report.sent} request(s)")
        for verdict, count in sorted(payload["verdicts"].items()):
            if count:
                print(f"  {verdict:<12} {count}")
        for lead in report.leads:
            print(f"  LEAD {lead.verdict}: {lead.detail}")
        print(f"  leads: {len(report.leads)} (a lead is not a finding)")
    return 0



def cmd_web3(args: argparse.Namespace) -> int:
    """Analyse a dApp frontend for transaction/signature construction risks.

    A lead, never a finding: a transaction or signature built from an untrusted
    source, an unbounded approval, a caller-chosen spender, or a replayable
    signature domain. ``NO_LEADS`` means "no lead in the read surface", never
    "safe"; the guarded twin must stay clean.
    """
    from .web3 import analyze_tree, render_text

    try:
        report = analyze_tree(args.path)
    except FileNotFoundError as exc:
        print(f"web3: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_text(report))
    if getattr(args, "record", False):
        from .findings import FindingRepository
        from .store_paths import findings_root
        from .web3 import write_report_findings

        repo = FindingRepository(args.findings or findings_root())
        written = write_report_findings(repo, report)
        if not args.json:
            print(f"  recorded: {len(written)} UNCONFIRMED lead record(s) under {repo.root}")
    return 0


def cmd_guard_trace(args: argparse.Namespace) -> int:
    """Trace the authorization guard around a service's handlers.

    The missing half of reachability triage: a handler that exists is not an
    endpoint that is reachable. A ``GUARDED`` tree means an auth
    middleware/allowlist/role wraps the service, so an "exposed endpoint" lead
    is suppressed; ``UNGUARDED`` means no guard was found and the lead stands
    (still not a finding); ``UNKNOWN`` means the tree could not be read. Exit 2
    on ``UNKNOWN`` so a failed read is never a clean answer.
    """
    from .guard_trace import evaluate_exposure

    result = evaluate_exposure(args.path)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"guard_status: {result['guard_status']}  verdict: {result['verdict']}  "
            f"({result['guard_count']} guard(s))"
        )
        print(result["reason"])
        for g in result["guards"][:25]:
            print(f"  {g['file']}:{g['line']}  {g['text'][:100]}")
    return 2 if result["guard_status"] == "UNKNOWN" else 0


def cmd_web_probe(args: argparse.Namespace) -> int:
    """Read-only web probes, plus the explicitly opted-in active probes.

    A result is a lead, never a finding. ``--record`` gives it a findings-repository
    record with the evidence id it was stored under; a record without evidence is
    refused, and no path here can set CONFIRMED.
    """
    from .evidence import EvidenceStore
    from .findings import FindingRepository
    from .models import AuthorizationRecord
    from .store_paths import evidence_root, findings_root
    from .web.active import ActiveProbe
    from .web.probe import WebProbe
    from .web.record import record_web_results
    from .web.triage import triage_web

    try:
        with open(args.authorization, encoding="utf-8") as fh:
            record = AuthorizationRecord(**json.load(fh))
        headers = _web_headers(args.header)
    except (OSError, TypeError, ValueError) as exc:
        print(f"web-probe: {exc}", file=sys.stderr)
        return 2

    _web_noise(args)
    try:
        probe = WebProbe(record, args.url, args.param, allow_private=args.allow_private,
                         timeout=args.timeout, headers=headers)
        results = probe.probe_all(include=tuple(args.probe) if args.probe else None)
        if args.active:
            active = ActiveProbe(record, args.url, headers=headers,
                                 allow_private=args.allow_private, timeout=args.timeout)
            other = _web_headers(args.other_header)
            active_results = active.probe_all(
                post_url=args.post_url, field=args.field,
                display_url=args.display_url, object_url=args.object_url,
                marker=args.marker, other_headers=other or None,
                graphql_url=args.graphql_url)
            if not active_results:
                print("web-probe: --active needs at least one of "
                      "--post-url/--field/--display-url, --object-url/--marker, "
                      "or --graphql-url", file=sys.stderr)
                return 2
            results.extend(active_results)
        if args.collaborator and args.collaborator_poll:
            results.append(probe.ssrf_remote(args.collaborator, args.collaborator_poll))
    except Exception as exc:  # noqa: BLE001
        print(f"web-probe: {exc}", file=sys.stderr)
        return 2

    store = EvidenceStore(Path(args.evidence_dir or evidence_root()))
    evidence_ids: dict[int, str] = {}
    for result in results:
        ev = store.put_json(result.to_dict(), kind=f"web-{result.kind}",
                            description=f"{result.kind} observed at {result.url}",
                            metadata={"media_type": "application/json"})
        evidence_ids[id(result)] = ev.evidence_id

    reproductions = {}
    reproduction_evidence = {}
    if args.reproduce:
        from .web.repro import reproduce_all
        for outcome in reproduce_all(
                results, record, control_url=args.control,
                allow_private=args.allow_private, headers=headers,
                engine=args.engine, timeout=args.timeout, param=args.param,
                browser=args.browser):
            match = next(r for r in results
                         if r.finding and r.kind == outcome.kind and r.url == outcome.url)
            ev = store.put_json(outcome.to_dict(),
                                kind=f"web-repro-{outcome.kind}",
                                description=f"{outcome.verdict} for {outcome.kind} at {outcome.url}",
                                metadata={"media_type": "application/json"})
            reproductions[id(match)] = outcome
            reproduction_evidence[id(match)] = ev.evidence_id

    recorded = []
    if args.record:
        repo = FindingRepository(args.findings_dir or findings_root(), args.findings_name)
        recorded = record_web_results(
            repo, results, target=args.url, evidence_ids=evidence_ids,
            authorization=record.program, victim_path=args.victim_path,
            param=args.param, repro_command=" ".join(sys.argv),
            reproductions=reproductions)

    payload = {
        "url": args.url,
        "probes": [r.to_dict() for r in results],
        "triage": [triage_web(r).to_dict() for r in results],
        "recorded": [o.to_dict() for o in recorded],
        "reproductions": [r.to_dict() for r in reproductions.values()],
        "evidence": [{"kind": r.kind, "evidence_id": evidence_ids[id(r)]}
                     for r in results],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for result, triage in zip(results, payload["triage"]):
            print(f"{'LEAD' if result.finding else 'clean':5} {result.kind:22} "
                  f"HTTP {result.status:3} {result.detail}")
            if result.finding:
                print(f"      triage={triage['verdict']} severity={triage['severity']} "
                      f"impact={triage['impact']}")
        for outcome in reproductions.values():
            print(f"      {outcome.summary()}")
            if outcome.detail:
                print(f"      {outcome.detail}")
        for outcome in recorded:
            if outcome.record is not None:
                print(f"      recorded {outcome.record.finding_id} "
                      f"({outcome.record.status})")
    return 1 if any(r.finding for r in results) else 0


def cmd_web_scan(args: argparse.Namespace) -> int:
    """Crawl an authorized origin, then drive the named tools against what it found."""
    from .evidence import EvidenceStore
    from .models import AuthorizationRecord
    from .store_paths import evidence_root
    from .web.scan import web_scan

    try:
        with open(args.authorization, encoding="utf-8") as fh:
            record = AuthorizationRecord(**json.load(fh))
        headers = _web_headers(args.header)
    except (OSError, TypeError, ValueError) as exc:
        print(f"web-scan: {exc}", file=sys.stderr)
        return 2
    _web_noise(args)
    try:
        result = web_scan(
            record, args.url, asset=args.asset or args.url, headers=headers,
            allow_private=args.allow_private, tools=tuple(args.tools),
            wordlist=args.wordlist or "", max_pages=args.max_pages,
            max_depth=args.max_depth, max_targets=args.max_targets,
            timeout=args.timeout, tool_timeout=args.tool_timeout,
            runtime=args.runtime, browser=args.browser, severity=args.severity)
    except Exception as exc:  # noqa: BLE001
        print(f"web-scan: {exc}", file=sys.stderr)
        return 2

    store = EvidenceStore(Path(args.evidence_dir or evidence_root()))
    evidence = []
    for run in result.runs:
        ev = store.put_json(run.to_dict(), kind=f"web-scan-{run.tool}",
                            description=f"{run.tool} scan of {run.target}",
                            metadata={"media_type": "application/json"})
        evidence.append({"tool": run.tool, "available": run.available,
                         "authorized": run.authorized, "findings": len(run.findings),
                         "evidence_id": ev.evidence_id, "reason": run.reason,
                         "parse_notes": run.parse_notes})
    payload = {"scan": result.to_dict(), "evidence": evidence}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"crawled {len(result.crawl.pages)} page(s), "
              f"{len(result.crawl.js_endpoints)} JS endpoint(s) from {result.base}")
        for entry in evidence:
            state = "ran" if entry["available"] else "unavailable"
            print(f"  {entry['tool']:8} {state:12} findings={entry['findings']} "
                  f"{entry['reason']}")
        for skip in result.skipped:
            print(f"  {skip['tool']:8} skipped      {skip['reason']}")
        for finding in result.findings():
            print(f"  LEAD {finding.get('tool', '')}: {finding.get('detail', '')} "
                  f"{finding.get('target', '')}")
    return 1 if result.findings() else 0


def cmd_web_crawl(args: argparse.Namespace) -> int:
    """Bounded, same-origin, read-only crawl to discover endpoints and parameters."""
    from .models import AuthorizationRecord
    from .web.crawl import crawl

    try:
        with open(args.authorization, encoding="utf-8") as fh:
            record = AuthorizationRecord(**json.load(fh))
        headers = _web_headers(getattr(args, "header", []))
    except (OSError, TypeError, ValueError) as exc:
        print(f"web-crawl: cannot load authorization record: {exc}", file=sys.stderr)
        return 2
    _web_noise(args)
    try:
        result = crawl(args.url, record=record, allow_private=args.allow_private,
                       headers=headers,
                       max_pages=args.max_pages, max_depth=args.max_depth,
                       timeout=args.timeout, runtime=args.runtime,
                       browser=getattr(args, "browser", None))
    except Exception as exc:  # noqa: BLE001
        print(f"web-crawl: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"crawled {len(result.pages)} page(s) from {result.base}")
        for page, params in result.params.items():
            print(f"  {page}  params={', '.join(params)}")
    return 0


def cmd_web_setup(args: argparse.Namespace) -> int:
    from .web.js_runtime import ensure_browser

    browser = getattr(args, "browser", None)
    if browser:
        import os

        if not os.path.isfile(browser):
            detail = f"browser not found: {browser}"
            print(json.dumps({"available": False, "detail": detail}, indent=2)
                  if args.json else f"web runtime capture: UNAVAILABLE — {detail}")
            return 2
        detail = f"using {browser}"
        print(json.dumps({"available": True, "detail": detail}, indent=2)
              if args.json else f"web runtime capture: AVAILABLE — {detail}")
        return 0
    available, detail = ensure_browser(install=args.install)
    if args.json:
        print(json.dumps({"available": available, "detail": detail}, indent=2))
    else:
        print(f"web runtime capture: {'AVAILABLE' if available else 'UNAVAILABLE'} — {detail}")
    return 0 if available else 2


def cmd_universal(args: argparse.Namespace) -> int:
    from .universal import (
        AdapterFactory,
        UniversalRunner,
        analyse_gaps,
        discover_technology,
        ingest_bundle,
        load_bundle,
        load_descriptors,
        render_decision,
        render_gaps,
    )
    sub = args.universal_command

    if sub == "ingest":
        bundle = load_bundle(args.bundle)
        record, decision = ingest_bundle(bundle)
        if args.out:
            Path(args.out).mkdir(parents=True, exist_ok=True)
            (Path(args.out) / "engagement.json").write_text(
                json.dumps(record.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        if args.json:
            print(json.dumps({"record": record.to_dict(), "decision": decision.to_dict()},
                             indent=2, sort_keys=True))
        else:
            print(f"program: {record.program} ({record.platform or 'platform unknown'})")
            print(f"record: v{record.version} digest={record.digest[:16]} "
                  f"verified={record.verify()}")
            print(f"scope: {', '.join(record.in_scope_assets) or 'none established'}")
            print(f"authorized: {', '.join(record.authorized_assets) or 'none'}")
            for note in record.uncertainties:
                print(f"  uncertainty: {note}")
            print(render_decision(decision))
        return 0 if decision.ready else 2

    if sub == "discover":
        report = discover_technology(args.path)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        else:
            print(report.render())
        return 0 if report.known else 2

    if sub == "plan":
        source = args.source or args.path
        if not source:
            print("universal plan: --source or --path is required", file=sys.stderr)
            return 2
        report = discover_technology(source)
        gaps = analyse_gaps(report)
        payload = {"technology": report.to_dict(), "gaps": gaps.to_dict()}
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(payload, indent=2, sort_keys=True),
                                      encoding="utf-8")
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(report.render())
            print()
            print(render_gaps(gaps))
        return 0 if gaps.status == "READY" else (2 if gaps.status == "BLOCKED" else 1)

    if sub == "tools":
        from .universal.toolsearch import (OverlayRegistry, ToolSearch,
                                           install_candidate, search_tools)

        store_root = args.store or str(Path.home() / ".blackheart" / "universal")
        overlay = OverlayRegistry(store_root)
        proposals_path = Path(store_root).expanduser() / "tools" / "proposals.json"
        command = args.tools_command

        if command == "search":
            result = search_tools(args.capability, limit=args.limit,
                                  search=ToolSearch()) if not args.no_verify else (
                ToolSearch()).search(args.capability, limit=args.limit, verify=False)
            proposals_path.parent.mkdir(parents=True, exist_ok=True)
            proposals_path.write_text(json.dumps(result.to_dict(), indent=2,
                                                 sort_keys=True), encoding="utf-8")
            if args.json:
                print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
            else:
                print(result.render())
                print()
                print(f"proposals: {proposals_path}")
                print("accept one with: blackheart universal tools accept --name NAME")
            # A search that reached no provider is a gap, not "no tool".
            return 0 if result.status == "OK" else (1 if result.status == "NO_MATCH" else 2)

        if command in ("accept", "install"):
            from .universal.toolsearch import Candidate

            proposals: list[dict] = []
            if proposals_path.is_file():
                proposals = json.loads(proposals_path.read_text(encoding="utf-8")).get(
                    "candidates", [])
            candidate = None
            for entry in proposals:
                if entry.get("name", "").casefold() == args.name.casefold():
                    candidate = Candidate.from_dict(entry)
                    break
            if candidate is None:
                print(f"universal tools: no proposal named {args.name!r}; run "
                      f"`universal tools search --capability ...` first",
                      file=sys.stderr)
                return 2
            if command == "accept":
                problems = ToolSearch().judge_accept(
                    candidate, allow_unpinned=args.allow_unpinned)
                if problems:
                    print(f"universal tools accept {candidate.name}: REFUSED -- "
                          + "; ".join(problems), file=sys.stderr)
                    return 2
                candidate.status = "ACCEPTED"
                entry = overlay.put(candidate, status="ACCEPTED",
                                    extra={"provenance": {
                                        "source": candidate.source,
                                        "provider": candidate.provider,
                                        "fetched_at": candidate.fetched_at}})
                if args.json:
                    print(json.dumps(entry, indent=2, sort_keys=True))
                else:
                    print(candidate.render())
                    print(f"accepted {candidate.name} into {overlay.path}")
                return 0
            entry = overlay.get(candidate.name)
            if entry is None:
                print(f"universal tools install {candidate.name}: it is not accepted; "
                      f"run `universal tools accept --name {candidate.name}` first",
                      file=sys.stderr)
                return 2
            accepted = Candidate.from_dict(entry)
            record = install_candidate(accepted, allow_unpinned=args.allow_unpinned,
                                       overlay=overlay)
            if args.json:
                print(json.dumps(record, indent=2, sort_keys=True))
            else:
                if record["installed"]:
                    print(f"installed {record['tool']} {record.get('version', '')} "
                          f"-> {record['binary']}")
                    print(f"  command: {record['command']}")
                else:
                    print(f"universal tools install {record['tool']}: FAILED -- "
                          f"{record['reason']}", file=sys.stderr)
            return 0 if record["installed"] else 1

        if command == "list":
            entries = overlay.entries()
            if args.json:
                print(json.dumps(entries, indent=2, sort_keys=True))
            else:
                if not entries:
                    print("no accepted tool in the overlay")
                for entry in entries:
                    print(f"{entry.get('name')} {entry.get('version', '')}  "
                          f"[{entry.get('status')}/{entry.get('fit', 'UNKNOWN')}]  "
                          f"{entry.get('installed_at') or entry.get('accepted_at', '')}")
            return 0

    if sub == "verify":
        from .universal.transfer import verify_store

        store_root = args.store or str(Path.home() / ".blackheart" / "universal")
        report = verify_store(store_root, base_root=args.base or None)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"store {report['root']}: "
                  + ("VERIFIED" if report["ok"] else "FAILED"))
            for engagement in report["engagements"]:
                print(f"  engagement {engagement['engagement']}: v{engagement['version']} "
                      f"digest {str(engagement['digest'])[:12]}... "
                      f"({engagement['logged_versions']} logged version(s))")
            for problem in report["problems"]:
                print(f"  problem: {problem}")
        return 0 if report["ok"] else 2

    if sub in ("export-store", "import-store"):
        from .universal.transfer import export_store, import_store

        store_root = args.store or str(Path.home() / ".blackheart" / "universal")
        if sub == "export-store":
            record = export_store(store_root, args.out)
            if args.json:
                print(json.dumps(record, indent=2, sort_keys=True))
            else:
                print(f"exported {record['files']} file(s) -> {record['archive']}")
                print(f"  sha256: {record['sha256']}")
                print(f"  verified store: {record['manifest']['verified']}")
            return 0
        record = import_store(args.archive, store_root,
                              expected_sha256=args.sha256,
                              overwrite=args.overwrite)
        if args.json:
            print(json.dumps(record, indent=2, sort_keys=True))
        else:
            state = "IMPORTED" if record["imported"] else "REFUSED"
            print(f"{state}: {record.get('reason', '')}")
            for tool in record.get("tools", []):
                mark = "ok" if tool["resolved"] else "MISSING"
                print(f"  tool {tool['tool']}: {mark}")
        return 0 if record["imported"] else 2

    if sub == "runtimes":
        from .universal.runtimes import install_runtime, replay_support, runtime_status

        if args.runtimes_command == "status":
            statuses = runtime_status(args.chain)
            if args.json:
                print(json.dumps([s.to_dict() for s in statuses], indent=2,
                                 sort_keys=True))
            else:
                for status in statuses:
                    print(status.render())
                print()
                print("replay: " + ", ".join(f"{k}={v}" for k, v in
                                              replay_support().items()))
            return 0 if all(s.ready for s in statuses) else 1
        record = install_runtime(args.chain, install=not args.no_install)
        if args.json:
            print(json.dumps(record, indent=2, sort_keys=True))
        else:
            state = "installed" if record.get("installed") else "not installed"
            print(f"{args.chain} {record.get('tool', '')}: {state}")
            if record.get("command"):
                print(f"  command: {record['command']}")
            if record.get("reason"):
                print(f"  reason: {record['reason']}")
        return 0 if record.get("installed") else 2

    if sub == "propose":
        from .universal.propose import propose_descriptor, read_docs, render_draft

        try:
            text, ref = read_docs(args.docs)
            descriptor = propose_descriptor(text, name=args.name,
                                            ecosystem=args.ecosystem, docs_ref=ref)
        except ValueError as exc:
            print(f"universal propose: {exc}", file=sys.stderr)
            return 2
        payload: dict = {"descriptor": descriptor}
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            path = out / f"{descriptor['name']}.json"
            path.write_text(json.dumps(descriptor, indent=2, sort_keys=True),
                            encoding="utf-8")
            payload["path"] = str(path)
        if args.probe:
            from .universal.adapters import AdapterFactory

            build = AdapterFactory().build(descriptor, write_tests=False,
                                          allow_probe_only=True)
            payload["probe_result"] = {"status": build.status,
                                       "validated": build.validated,
                                       "registered": build.registered,
                                       "probe": build.probe,
                                       "failed_check": build.failed_check}
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(render_draft(descriptor))
            if payload.get("path"):
                print(f"  draft: {payload['path']}")
            probe = payload.get("probe_result")
            if probe:
                print(f"  probe: {probe['status']} (validated={probe['validated']}, "
                      f"registered={probe['registered']})")
                if probe.get("failed_check"):
                    print(f"  failed: {probe['failed_check']}")
        if payload.get("probe_result"):
            return 0 if payload["probe_result"]["status"] in (
                "PROBE_ONLY", "VALIDATED", "REUSED") else 1
        return 0

    if sub == "adapters":
        factory = AdapterFactory(store_root=args.store or None)
        descriptors = load_descriptors(args.dir)
        if not descriptors:
            print(f"universal adapters: no descriptor in {args.dir}", file=sys.stderr)
            return 2
        from .environments.registry import EnvironmentRegistry

        env_registry = EnvironmentRegistry()
        built = [factory.build(d, workdir=args.workdir,
                               registry=env_registry,
                               write_tests=not args.no_tests,
                               run_tests=args.run_tests)
                 for d in descriptors]
        for result in built:
            factory.remember(result)
        results = [r.to_dict() for r in built]
        if args.json:
            print(json.dumps(results, indent=2, sort_keys=True))
        else:
            for result in results:
                print(f"adapter {result['descriptor']['name']}: {result['status']}"
                      f"{' (registered)' if result['registered'] else ''}")
                for check in result["checks"]:
                    print(f"  [{'PASS' if check['passed'] else 'FAIL'}] {check['name']}")
        return 0 if all(r["validated"] for r in results) else 1

    if sub == "run":
        runner = UniversalRunner(base_root=args.base or None,
                                 store_root=args.store or None)
        result = runner.run(
            args.bundle, source=args.source, install_tools=args.install_tools,
            search_tools=args.search_tools,
            allow_repo_installer=args.allow_repo_installer,
            adapter_dirs=tuple(args.adapter_dir or ()),
            time_budget=args.time_budget, max_depth=args.depth,
            protocol=not args.no_protocol, contract=args.contract or "",
            control_source=args.control_source or "",
            resume=not args.no_resume)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        else:
            print(result.render())
        return {"FINDING": 0, "LEAD": 0, "READY": 0, "INCOMPLETE": 1, "BLOCKED": 2}.get(
            result.status, 1)

    if sub == "status":
        run_json = Path(args.base) / args.engagement / "run.json"
        if not run_json.is_file():
            print(f"universal status: no run at {run_json}", file=sys.stderr)
            return 2
        payload = json.loads(run_json.read_text(encoding="utf-8"))
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"engagement {payload['engagement_id']}: {payload['status']}")
            for phase in payload.get("phases", []):
                print(f"  {phase['phase']:12} {phase['status']:10} {phase['summary'][:100]}")
        return 0

    print(f"universal: unknown subcommand {sub!r}", file=sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="blackheart", description="Adversarial exploit engine")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("tools", help="toolchain registry")
    tsub = t.add_subparsers(dest="sub", required=True)
    tv = tsub.add_parser("verify", help="verify toolchain")
    tv.add_argument("--out", default="research/private/tools/registry.json")
    tv.add_argument("--strict", action="store_true",
                    help="also fail when a licence-gated tool (codeql) is absent; "
                         "by default its absence is declared, with the manual step printed")
    tv.set_defaults(func=cmd_tools_verify)
    ti = tsub.add_parser("install",
                         help="install tools through the toolchain recipes")
    ti.add_argument("tools", nargs="*",
                    help="tool names (default: every missing registry tool)")
    ti.add_argument("--no-auto-install", dest="install", action="store_false",
                    default=True, help="report the recipes without running them")
    ti.add_argument("--allow-remote-installer", action="store_true",
                    help="allow the repository's install.sh / a tool's official "
                         "shell installer (a supply-chain action)")
    ti.set_defaults(func=cmd_tools_install)

    tr = tsub.add_parser(
        "run",
        help="drive a live tool against an AUTHORIZED asset and record the evidence",
    )
    tr.add_argument("tool", choices=["ffuf", "gobuster", "nuclei", "sqlmap", "dalfox", "gitleaks"],
                    help="the tool adapter to drive")
    tr.add_argument("target", help="the target URL/path (ffuf needs a FUZZ keyword in the URL)")
    tr.add_argument("--wordlist", help="wordlist path (required for ffuf/gobuster)")
    tr.add_argument("--asset", default="", help="the authorized asset name the gate checks")
    tr.add_argument("--authorization", required=True,
                    help="path to a JSON authorization record (blackheart scope)")
    tr.add_argument("--evidence-dir", default="research/private/tools/evidence",
                    help="evidence store directory")
    tr.set_defaults(func=cmd_tools_run)

    tprov = tsub.add_parser(
        "provision",
        help="detect a stack and provision the verified tools it needs (fail-closed)",
    )
    tprov.add_argument("--source", required=True,
                       help="the contract/codebase tree to provision for")
    tprov.add_argument("--install", action="store_true",
                       help="install missing tools via their official package managers (a "
                            "supply-chain action; manual/install.sh recipes are only reported)")
    tprov.add_argument("--json", action="store_true")
    tprov.set_defaults(func=cmd_tools_provision)

    dep = sub.add_parser(
        "deployed",
        help="verify a deployed contract's real on-chain facts (read-only, no transactions)",
    )
    dep.add_argument("address", help="contract address to verify")
    dep.add_argument("--rpc", help="JSON-RPC endpoint (default: BLACKHEART_ETH_RPC or a public RPC)")
    dep.add_argument("--block", type=int, help="block number to read at (default: latest)")
    dep.add_argument("--no-proxy", action="store_true", help="skip proxy-slot detection")
    dep.add_argument("--selectors",
                     help="semicolon-separated function signatures to fingerprint in the bytecode")
    dep.add_argument("--json", action="store_true")
    dep.set_defaults(func=cmd_deployed)

    fe = sub.add_parser(
        "feasibility",
        help="bind a certified witness to a live deployment at a pinned block "
             "(FEASIBLE / INFEASIBLE / UNKNOWN + value at risk; read-only)",
    )
    fe.add_argument("--chain", default="mainnet")
    fe.add_argument("--chain-id", type=int, default=None, dest="chain_id")
    fe.add_argument("--address", required=True, help="target contract address")
    fe.add_argument("--name", default="", help="target model name (for the report)")
    fe.add_argument("--at-block", type=int, required=True, dest="at_block",
                    help="pinned block number the reads are taken at")
    fe.add_argument("--asset", action="append", default=[], dest="assets",
                    help="NAME:0xADDRESS of an asset the target holds (repeatable)")
    fe.add_argument("--selector", action="append", default=[], dest="selectors",
                    help="required selector (0x........) or signature (repeatable)")
    fe.add_argument("--no-require-source", dest="require_source",
                    action="store_false", default=True,
                    help="do not require a verified source binding")
    fe.add_argument("--rpc", default="")
    fe.add_argument("--json", action="store_true")
    fe.set_defaults(func=cmd_feasibility)

    rp = sub.add_parser(
        "rpc",
        help="resolve a usable free RPC endpoint (or report every candidate's health)",
    )
    rp.add_argument("--chain", default="mainnet",
                    help="chain name or id (mainnet, arbitrum, base, 137, ...)")
    rp.add_argument("--rpc", default="",
                    help="operator endpoint used verbatim, never replaced")
    rp.add_argument("--all", action="store_true",
                    help="probe every curated and registry candidate and report each")
    rp.add_argument("--probe", default="",
                    help="probe one endpoint and report whether it serves reads")
    rp.add_argument("--shallow", action="store_true",
                    help="eth_chainId only (a node that refuses state reads passes)")
    rp.add_argument("--no-cache", action="store_true",
                    help="ignore a previously proven endpoint")
    rp.add_argument("--timeout", type=int, default=15)
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_rpc)

    dp = sub.add_parser(
        "deployment",
        help="bind a live deployment to verified source and a compatibility record",
    )
    dps = dp.add_subparsers(dest="sub", required=True)
    db = dps.add_parser("bind", help="resolve chain/source/component and emit a record")
    db.add_argument("address")
    db.add_argument("--chain", type=int, default=1)
    db.add_argument("--repository", required=True)
    db.add_argument("--commit", required=True)
    db.add_argument("--rpc", default="")
    db.add_argument("--component", default="")
    db.add_argument("--source", default="",
                    help="bind this local Solidity file/tree instead of an "
                         "explorer-verified bundle; the runtime comparison is "
                         "still required and recorded as source_origin=local-source")
    db.add_argument("--smoke-test", choices=["auto", "passed", "failed", "not-run"],
                    default="auto")
    db.add_argument("--timeout", type=int, default=300)
    db.add_argument("--include-path", action="append", default=[], dest="include_path",
                    help="extra Solidity import root (repeatable), e.g. a node_modules dir")
    db.add_argument("--remapping", action="append", default=[], dest="remapping",
                    help="solc remapping (repeatable), e.g. "
                         "@openzeppelin/=node_modules/@openzeppelin/")
    db.add_argument("--compiler", default="",
                    help="the compiler the deployment was built with: a solc version "
                         "(fetched SHA-256 verified) or a binary path; a recompile with "
                         "a newer compiler cannot reproduce an older runtime")
    db.add_argument("--no-equivalence", dest="equivalence",
                    action="store_false", default=True,
                    help="skip the recompiled-source selector/layout equivalence check")
    db.add_argument("--out", default="")
    db.add_argument("--json", action="store_true")
    db.set_defaults(func=cmd_deployment)

    dc = dps.add_parser(
        "check",
        help="classify a deployment read-only (LIVE / NOT_DEPLOYED / STALE_SOURCE / UNKNOWN)",
    )
    dc.add_argument("--address", required=True)
    dc.add_argument("--chain", type=int, default=1)
    dc.add_argument("--rpc", default="")
    dc.add_argument("--block", type=int, default=None)
    dc.add_argument("--json", action="store_true")
    dc.set_defaults(func=cmd_deployment_check)

    ls = sub.add_parser(
        "live-state",
        help="read a real on-chain event object (read-only) to seed a fork scenario",
    )
    ls.add_argument("--address", required=True)
    ls.add_argument("--topic", required=True, help="event signature hash (topic0)")
    ls.add_argument("--chain", type=int, default=1)
    ls.add_argument("--rpc", default="")
    ls.add_argument("--from-block", default="earliest",
                    help="start block tag (earliest, latest, or 0x...)")
    ls.add_argument("--to-block", default="latest",
                    help="end block tag (earliest, latest, or 0x...)")
    ls.add_argument("--max", type=int, default=200)
    ls.add_argument("--json", action="store_true")
    ls.set_defaults(func=cmd_live_state)

    mon = sub.add_parser(
        "monitor",
        help="watch live UMA/Oval/Across contracts for post-audit code drift (read-only)",
    )
    msub = mon.add_subparsers(dest="sub", required=True)

    mt = msub.add_parser("targets", help="list the watched contract registry")
    mt.add_argument("--json", action="store_true")
    mt.set_defaults(func=cmd_monitor_targets)

    mr = msub.add_parser("run", help="poll every target and report code drift")
    mr.add_argument("--rpc", help="JSON-RPC endpoint (default: BLACKHEART_ETH_RPC or a public archive RPC)")
    mr.add_argument("--target", action="append", dest="targets",
                    help="limit to a target key (repeatable)")
    mr.add_argument("--baseline", help="path to a pinned baseline to compare against")
    mr.add_argument("--save", help="write this run's observations as a new baseline")
    mr.add_argument("--json", action="store_true")
    mr.set_defaults(func=cmd_monitor_run)

    mb = msub.add_parser("baseline", help="write a pinned baseline of current deployed code")
    mb.add_argument("--rpc", help="JSON-RPC endpoint (default: BLACKHEART_ETH_RPC or a public archive RPC)")
    mb.add_argument("--out", default="research/private/monitor-baseline.json",
                    help="path to write the baseline JSON")
    mb.add_argument("--json", action="store_true")
    mb.set_defaults(func=cmd_monitor_baseline)

    rt = sub.add_parser("retest", help="re-run a finding's PoC: still-reproducible / fixed / cannot-confirm")
    rt.add_argument("finding_id", help="the finding to retest")
    rt.add_argument("command", nargs=argparse.REMAINDER, help="reproduction command after --")
    rt.add_argument("--findings", default="research/private/findings", help="repository directory")
    rt.add_argument("--name", default="findings", help="repository log name")
    rt.add_argument("--timeout", type=float, default=600.0)
    rt.add_argument("--evidence", action="append", help="evidence id to attach (repeatable)")
    rt.add_argument("--json", action="store_true")
    rt.set_defaults(func=cmd_retest)

    ex = sub.add_parser("export", help="tamper-evident findings export (build/verify)")
    exs = ex.add_subparsers(dest="export_command")
    exb = exs.add_parser("build", help="bundle findings + evidence + chain into a ZIP")
    exb.add_argument("--out", required=True, help="output ZIP path")
    exb.add_argument("--finding", action="append", default=[], help="a finding id (repeatable); default all")
    exb.add_argument("--findings", default="research/private/findings", help="repository directory")
    exb.add_argument("--name", default="findings", help="repository log name")
    exb.add_argument("--evidence-root", default=None)
    exb.add_argument("--chain-log", default=None)
    exb.set_defaults(func=cmd_export_build)
    exv = exs.add_parser("verify", help="verify an export offline (no BLACKHEART, stores or network)")
    exv.add_argument("archive")
    exv.add_argument("--sha256", default="", help="independently supplied archive SHA-256 (optional sha256: prefix)")
    exv.add_argument("--json", action="store_true")
    exv.set_defaults(func=cmd_export_verify)

    oob = sub.add_parser("oob", help="task-scoped out-of-band callback tokens (blind SSRF/XSS)")
    oobs = oob.add_subparsers(dest="oob_command")
    oa = oobs.add_parser("allocate", help="allocate a callback token bound to one task")
    oa.add_argument("--task", required=True)
    oa.add_argument("--label", default="probe")
    oa.add_argument("--base", required=True, help="public callback base URL, e.g. https://oob.example")
    oa.add_argument("--secret", default="", help="hex HMAC secret (shared with the listener); default random")
    oa.set_defaults(func=cmd_oob_allocate)

    fg = sub.add_parser(
        "forge",
        help="compose the frontier security-model strengths locally: "
             "context, review, remediate, fuse",
    )
    fgsub = fg.add_subparsers(dest="forge_action", required=True)

    fc = fgsub.add_parser(
        "context", help="build the compact attack context of a source tree")
    fc.add_argument("source")
    fc.add_argument("--contract", default="")
    fc.add_argument("--changed", action="append", default=None,
                    help="changed path (repeatable)")
    fc.add_argument("--since", default="", help="git ref: derive the changed surface")
    fc.add_argument("--json", action="store_true")
    fc.add_argument("--out", help="write the context to this file")
    fc.add_argument("--protocol", action="store_true",
                    help="compose the tree's contracts and derive their invariants")
    fc.add_argument("--certify", action="store_true",
                    help="run the bounded certifier and attach its verdict")
    fc.add_argument("--depth", type=int, default=3)
    fc.add_argument("--max-sequences", type=int, default=200_000)
    fc.set_defaults(func=cmd_forge)

    fr = fgsub.add_parser(
        "review", help="review a change: a witness or a residual, never clean")
    fr.add_argument("source")
    fr.add_argument("--since", default="")
    fr.add_argument("--contract", default="")
    fr.add_argument("--depth", type=int, default=4)
    fr.add_argument("--json", action="store_true")
    fr.add_argument("--protocol", action="store_true",
                    help="compose the tree's contracts")
    fr.add_argument("--rounds", type=int, default=1,
                    help="escalation rounds; each raises the depth and budget")
    fr.add_argument("--time-budget", type=float, default=120.0,
                    help="wall-clock cap for the escalation loop")
    fr.set_defaults(func=cmd_forge)

    fm = fgsub.add_parser(
        "remediate", help="find -> verify -> fix: a proven patch and its diff")
    fm.add_argument("source")
    fm.add_argument("--contract", default="")
    fm.add_argument("--depth", type=int, default=4)
    fm.add_argument("--max-sequences", type=int, default=200_000)
    fm.add_argument("--compatibility", required=True,
                    help="validated compatibility record")
    fm.add_argument("--repository", default="")
    fm.add_argument("--commit", default="")
    fm.add_argument("--out-dir", default="")
    fm.add_argument("--json", action="store_true")
    fm.add_argument("--protocol", action="store_true",
                    help="compose the tree's contracts before certifying")
    fm.add_argument("--poc", action="store_true",
                    help="run the target and the patched control as Foundry tests")
    fm.add_argument("--poc-timeout", type=int, default=600)
    fm.set_defaults(func=cmd_forge)

    ff = fgsub.add_parser(
        "fuse", help="rank the context into a transparent plan")
    ff.add_argument("source")
    ff.add_argument("--since", default="")
    ff.add_argument("--json", action="store_true")
    ff.add_argument("--candidate", default="",
                    help="candidate record JSON to hand to the bounty gate")
    ff.set_defaults(func=cmd_forge)

    gr = sub.add_parser("graph", help="query the dual research graph (asset + exploration + coverage)")
    gr.add_argument("--db", default="research/private/graph.db", help="SQLite graph path")
    gsub = gr.add_subparsers(dest="sub", required=True)
    gc = gsub.add_parser("coverage", help="asset test coverage (tested / untested)")
    gc.add_argument("--company")
    gc.add_argument("--json", action="store_true")
    gc.set_defaults(func=cmd_graph)
    gl = gsub.add_parser("lineage", help="a node's lineage (goal -> finding)")
    gl.add_argument("node", type=int)
    gl.set_defaults(func=cmd_graph)

    astr = sub.add_parser(
        "ast-synth",
        help="synthesise the model from a solc AST (statement structure from the AST)",
    )
    astr.add_argument("--ast", required=True,
                      help="source-unit AST, combined-json, build-info file or directory")
    astr.add_argument("--source", required=True,
                      help="the Solidity source tree the AST was produced from")
    astr.add_argument("--contract", default="")
    astr.add_argument("--solc-version", default="",
                      help="compiler version for wrapping semantics when the "
                           "source declares no pragma")
    astr.add_argument("--json", action="store_true")
    astr.set_defaults(func=cmd_ast_synth)

    ir = sub.add_parser(
        "ir",
        help="build compiler-grade IR and an interprocedural call graph",
    )
    ir.add_argument("source", help="Solidity source file, or a source tree with --ast")
    ir.add_argument("--ast", help="existing source-unit AST JSON")
    ir.add_argument("--solc", default="solc", help="solc binary")
    ir.add_argument("--include", action="append", help="solc --include-path (repeatable)")
    ir.add_argument("--remapping", action="append", help="solc remapping (repeatable)")
    ir.add_argument("--json", action="store_true")
    ir.set_defaults(func=cmd_ir)

    bl = sub.add_parser(
        "belief",
        help="falsify a target's claims before believing anything about it",
    )
    bl.add_argument("path")
    bl.add_argument("--language", default="auto")
    bl.add_argument("--json", action="store_true")
    bl.add_argument("--out", help="write the belief ledger to this file")
    bl.add_argument("--check", metavar="LEDGER",
                    help="refuse unless LEDGER falsified this exact target")
    bl.set_defaults(func=cmd_belief)

    sv = sub.add_parser(
        "svm",
        help="study a Solana target, then probe it read-only",
    )
    svsub = sv.add_subparsers(dest="svm_action", required=True)

    svs = svsub.add_parser(
        "study",
        help="study the target and try to disprove the hypothesis before probing",
    )
    svs.add_argument("--hypothesis", required=True)
    svs.add_argument("--path", help="source tree to bind the study to")
    svs.add_argument("--program", help="on-chain program id to study")
    svs.add_argument("--market", help="account holding stored CPI contexts")
    svs.add_argument("--alt", help="address lookup table the contexts index")
    svs.add_argument("--cpi-offset", type=int, help="byte offset of the CPI context list")
    svs.add_argument("--emissions-offset", type=int, help="byte offset of the emission vector")
    svs.add_argument("--rpc")
    svs.add_argument("--json", action="store_true")
    svs.add_argument("--out", help="write the study record to this file")
    svs.set_defaults(func=cmd_svm)

    svp = svsub.add_parser(
        "probe",
        help="simulate a probe; refused unless a study survived",
    )
    svp.add_argument("--spec", required=True, help="JSON probe spec")
    svp.add_argument("--study", help="study record the probe must be justified by")
    svp.add_argument("--path", help="source tree the study was bound to")
    svp.add_argument("--rpc")
    svp.add_argument("--json", action="store_true")
    svp.set_defaults(func=cmd_svm)

    sva = svsub.add_parser("alt", help="decode an address lookup table")
    sva.add_argument("--address", required=True)
    sva.add_argument("--rpc")
    sva.add_argument("--json", action="store_true")
    sva.set_defaults(func=cmd_svm)

    it = sub.add_parser(
        "intake",
        help="traverse any tree and report what can and cannot be modelled",
    )
    it.add_argument("path")
    it.add_argument("--json", action="store_true")
    it.add_argument("--max-file-bytes", type=int, default=2_000_000)
    it.add_argument("--allow-unscanned", action="append", default=[], metavar="LANG")
    it.add_argument("--skip-dir", action="append", default=[], metavar="NAME")
    it.set_defaults(func=cmd_intake)

    mat = sub.add_parser(
        "math",
        help="exact-rational differential: the contract's integer maths vs a Fraction",
    )
    mathsub = mat.add_subparsers(dest="math_cmd", required=True)

    mm = mathsub.add_parser("models", help="list the registered numeric models")
    mm.add_argument("--json", action="store_true")
    mm.set_defaults(func=cmd_math)

    mr = mathsub.add_parser("run", help="run a registered numeric model")
    mr.add_argument("--model", required=True)
    mr.add_argument("--budget", type=int, default=20000)
    mr.add_argument("--json", action="store_true")
    mr.set_defaults(func=cmd_math)

    ms = mathsub.add_parser(
        "source", help="derive the model from one Solidity function and run it")
    ms.add_argument("path", help="a .sol file")
    ms.add_argument("--function", required=True)
    ms.add_argument("--contract", default="")
    ms.add_argument("--param", action="append", default=[],
                    metavar="NAME=v1,v2",
                    help="the sweep for one parameter (an undeclared one is swept "
                         "over a derived adversarial grid, and the result says so)")
    ms.add_argument("--invariant", action="append", default=[],
                    metavar="KIND:EXPR[:OTHER][:TOL]",
                    help="residual|rounding|no-gain|bound; repeatable")
    ms.add_argument("--deployment", default="",
                    help="a `deployment bind` record: a witness is BOUND to it "
                         "only when the record proves this tree is the deployed "
                         "runtime (fail-closed)")
    ms.add_argument("--prove", action="store_true",
                    help="prove the declared properties over the whole domain "
                         "instead of sweeping it; a finite declared domain is "
                         "proven by exhaustive coverage, a --domain range by a "
                         "sound interval proof, and a failure is UNPROVEN with "
                         "the open goal printed (never a negative)")
    ms.add_argument("--domain", action="append", default=[],
                    metavar="NAME=LO:HI",
                    help="the range a --prove run reasons over (e.g. "
                         "x=0:2**256-1); repeatable. Without it the domain is "
                         "the declared --param values")
    ms.add_argument("--budget", type=int, default=20000)
    ms.add_argument("--wrap", action="store_true",
                    help="model pre-0.8 wrapping arithmetic (a 0.7 project's '+' "
                         "wraps silently; the guard is what makes it safe)")
    ms.add_argument("--json", action="store_true")
    ms.set_defaults(func=cmd_math)

    fin = sub.add_parser(
        "financial",
        help="the financial-model class: exploits a code review cannot see",
    )
    finsub = fin.add_subparsers(dest="financial_cmd", required=True)

    fc = finsub.add_parser("classes", help="list the financial-model classes and their pairs")
    fc.add_argument("--json", action="store_true")
    fc.set_defaults(func=cmd_financial)

    fd = finsub.add_parser("detect", help="find the shape in real source (a lead)")
    fd.add_argument("path", help="a .sol file or a directory")
    fd.add_argument("--json", action="store_true")
    fd.set_defaults(func=cmd_financial)

    fs = finsub.add_parser(
        "stress",
        help="price a declared financial model with the external price held constant",
    )
    fs.add_argument("--model", help="a JSON file declaring the model, or '-' for stdin")
    fs.add_argument("--pay-rate", type=float)
    fs.add_argument("--book-rate", type=float)
    fs.add_argument("--capital", type=float)
    fs.add_argument("--loops", type=int, default=1)
    fs.add_argument("--kind", choices=("dual-valuation", "liquidation-feedback"))
    fs.add_argument("--json", action="store_true")
    fs.set_defaults(func=cmd_financial)
    fi = finsub.add_parser(
        "incentives",
        help="price every declared deviation of a market scenario: is any profitable?",
    )
    fi.add_argument("--scenario", required=True,
                    help="a JSON scenario file (the sandbox format), or '-'")
    fi.add_argument("--space", action="append", default=[],
                    metavar="INDEX:PARAM=v1,v2",
                    help="a deviation dimension, e.g. 1:amount=1000000,100000000")
    fi.add_argument("--limit", type=int, default=256)
    fi.add_argument("--json", action="store_true")
    fi.set_defaults(func=cmd_financial, financial_command="incentives")

    mp = sub.add_parser(
        "manipulation",
        help="how a protocol can be made to release value (catalog, match, chains, plan, model)",
    )
    mpsub = mp.add_subparsers(dest="manip_cmd", required=True)

    mc = mpsub.add_parser("catalog", help="list the manipulation primitives")
    mc.add_argument("--family", choices=("fund_release", "accounting",
                                         "authorization", "market", "state_machine"))
    mc.add_argument("--json", action="store_true")
    mc.set_defaults(func=cmd_manipulation)

    mmodel = mpsub.add_parser(
        "model",
        help="derive a manipulable venue model from source and run it",
    )
    mmodel.add_argument("--source", required=True, help="a .sol file or a directory")
    mmodel.add_argument("--contract", help="the contract to model when a tree is ambiguous")
    mmodel.add_argument("--control-source", help="the guarded twin to run the same primitive against")
    mmodel.add_argument("--control-contract",
                        help="the contract in the control source (defaults to the target's)")
    mmodel.add_argument("--param", action="append", metavar="NAME=VALUE",
                        help="declare a parameter the source does not state, e.g. a "
                             "pool's live reserves (repeatable; the value is labelled "
                             "declared, never presented as read from the source)")
    mmodel.add_argument("--json", action="store_true")
    mmodel.set_defaults(func=cmd_manipulation)

    mm = mpsub.add_parser("match", help="match the catalog to a source tree")
    mm.add_argument("--source", required=True, help="a .sol file or a directory")
    mm.add_argument("--contract", help="limit to one contract name")
    mm.add_argument("--json", action="store_true")
    mm.set_defaults(func=cmd_manipulation)

    mch = mpsub.add_parser("chains", help="compose matched primitives into chains")
    mch.add_argument("--source", required=True)
    mch.add_argument("--contract")
    mch.add_argument("--max-steps", type=int, default=3)
    mch.add_argument("--json", action="store_true")
    mch.set_defaults(func=cmd_manipulation)

    mpl = mpsub.add_parser("plan", help="assemble the leads, chains and honesty line")
    mpl.add_argument("--source", required=True)
    mpl.add_argument("--contract")
    mpl.add_argument("--max-steps", type=int, default=3)
    mpl.add_argument("--json", action="store_true")
    mpl.set_defaults(func=cmd_manipulation)

    mrec = mpsub.add_parser("record", help="write each lead to the findings repository")
    mrec.add_argument("--source", required=True)
    mrec.add_argument("--contract")
    mrec.add_argument("--max-steps", type=int, default=3)
    mrec.add_argument("--findings", required=True, help="findings repository directory")
    mrec.add_argument("--findings-name", default="findings")
    mrec.add_argument("--repository", default="", help="target repository URL (provenance)")
    mrec.add_argument("--json", action="store_true")
    mrec.set_defaults(func=cmd_manipulation)

    mpr = mpsub.add_parser("probe", help="run a lead's probe as a gated fork scenario")
    mpr.add_argument("--lead", required=True)
    mpr.add_argument("--scenario", help="JSON scenario file (calls/fund/balance_deltas)")
    mpr.add_argument("--template", action="store_true",
                     help="print a JSON skeleton and exit")
    mpr.add_argument("--render", action="store_true",
                     help="print the rendered Foundry test and exit")
    mpr.add_argument("--rpc", default="", help="fork RPC URL")
    mpr.add_argument("--compatibility", help="compatibility record path or JSON")
    mpr.add_argument("--target-component", default="")
    mpr.add_argument("--repository", default="")
    mpr.add_argument("--commit", default="")
    mpr.add_argument("--block", type=int)
    mpr.add_argument("--timeout", type=int, default=600)
    mpr.add_argument("--json", action="store_true")
    mpr.set_defaults(func=cmd_manipulation)

    mt = sub.add_parser(
        "metamorphic",
        help="compare two executions that should be equal; flag the actor who gains",
    )
    mt.add_argument("--source", help="a source tree to derive a model from")
    mt.add_argument("--contract", default="", help="the contract to model in --source")
    mt.add_argument("--target", help="a registered invariant-engine target name")
    mt.add_argument("--fork", help="run on a real EVM fork from a JSON spec (anvil)")
    mt.add_argument("--rpc", help="fork RPC (default: $BLACKHEART_ETH_RPC, then discovery)")
    mt.add_argument("--block", type=int, help="pin the fork block")
    mt.add_argument("--tol", type=float, default=1e-9,
                    help="relative tolerance (a difference at or below it is dust)")
    mt.add_argument("--abs-tol", type=int, default=0,
                    help="absolute tolerance floor (in the field's own unit)")
    mt.add_argument("--max-plans", type=int, default=120)
    mt.add_argument("--seed", action="append", metavar="ACTOR=VALUE",
                    help="give an actor starting capital in a --source model "
                         "(repeatable; applied to per-actor asset mappings only)")
    mt.add_argument("--json", action="store_true")
    mt.set_defaults(func=cmd_metamorphic)

    fs = sub.add_parser(
        "falsify",
        help="settle a hypothesis with a runnable probe; a refutation is remembered",
    )
    fssub = fs.add_subparsers(dest="falsify_cmd", required=True)

    fr = fssub.add_parser("run", help="run a declared probe spec and settle it")
    fr.add_argument("--spec", required=True, help="JSON probe spec (lead/scenario/claim)")
    fr.add_argument("--rpc", default="")
    fr.add_argument("--compatibility")
    fr.add_argument("--target-component", default="")
    fr.add_argument("--repository", default="")
    fr.add_argument("--commit", default="")
    fr.add_argument("--block", type=int)
    fr.add_argument("--timeout", type=int, default=600)
    fr.add_argument("--memory", default="research/private/memory")
    fr.add_argument("--engagement", default="research")
    fr.add_argument("--json", action="store_true")
    fr.set_defaults(func=cmd_falsify)

    frec = fssub.add_parser("record", help="record a probe you ran yourself")
    frec.add_argument("--id", required=True, dest="hypothesis_id")
    frec.add_argument("--claim", required=True)
    frec.add_argument("--command", required=True)
    frec.add_argument("--expected", default="")
    frec.add_argument("--exit", type=int, default=None)
    frec.add_argument("--observed", default="")
    frec.add_argument("--ran", action="store_true")
    frec.add_argument("--memory", default="research/private/memory")
    frec.add_argument("--engagement", default="research")
    frec.add_argument("--json", action="store_true")
    frec.set_defaults(func=cmd_falsify)

    r = sub.add_parser(
        "recruit",
        help="find a published program, decide from its own policy, work its scope read-only",
    )
    rsub = r.add_subparsers(dest="sub", required=True)

    rl = rsub.add_parser("list", help="list programs the registry or an operator file knows")
    rl.add_argument("--registry", help="path to targets.json (default: package registry)")
    rl.add_argument("--file", help="operator JSON: {\"programs\": [...]}")
    rl.add_argument("--group", help="limit to one registry group")
    rl.add_argument("--limit", type=int, default=0)
    rl.add_argument("--json", action="store_true")
    rl.set_defaults(func=cmd_recruit_list)

    rp = rsub.add_parser("plan", help="decide one program from its own official policy")
    rp.add_argument("--slug", required=True)
    rp.add_argument("--registry", help="path to targets.json (default: package registry)")
    rp.add_argument("--file", help="operator JSON: {\"programs\": [...]}")
    rp.add_argument("--out", help="write decision.json here")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_recruit_plan)

    rr = rsub.add_parser(
        "run", help="materialize the in-scope repository read-only and run the mission")
    rr.add_argument("--slug", required=True)
    rr.add_argument("--registry", help="path to targets.json (default: package registry)")
    rr.add_argument("--file", help="operator JSON: {\"programs\": [...]}")
    rr.add_argument("--out", help="artifact directory (default: research/recruit/SLUG)")
    rr.add_argument("--contract", default="", help="restrict the run to one contract")
    rr.add_argument("--severity", default="", help="asserted impact, priced by the policy")
    rr.add_argument("--protocol", action="store_true",
                    help="compose the target's call closure into one protocol model")
    rr.add_argument("--allow-unscanned", action="append", default=[], metavar="LANG",
                    help="record an explicit partial exception for one language")
    rr.add_argument("--time-budget", type=float, default=900.0, metavar="SECONDS",
                    help="wall-clock bound for the mission's search (default 900; "
                         "0 keeps it unbounded, and a run that spends it reports "
                         "INCOMPLETE rather than a clean result)")
    rr.add_argument("--json", action="store_true")
    rr.set_defaults(func=cmd_recruit_run)

    uni = sub.add_parser(
        "universal",
        help="any programme in -> technology, toolchain, adapters, research, verification",
    )
    usub = uni.add_subparsers(dest="universal_command", required=True)

    ui = usub.add_parser("ingest", help="normalize a programme bundle into an engagement record")
    ui.add_argument("--bundle", required=True, help="JSON bundle of programme details")
    ui.add_argument("--out", help="directory to write engagement.json")
    ui.add_argument("--json", action="store_true")
    ui.set_defaults(func=cmd_universal)

    ud = usub.add_parser("discover", help="detect the technology of a tree")
    ud.add_argument("--path", required=True)
    ud.add_argument("--json", action="store_true")
    ud.set_defaults(func=cmd_universal)

    up = usub.add_parser("plan", help="technology + capability gaps for a tree")
    up.add_argument("--path", default="")
    up.add_argument("--source", default="")
    up.add_argument("--out", help="write the plan JSON here")
    up.add_argument("--json", action="store_true")
    up.set_defaults(func=cmd_universal)

    ua = usub.add_parser("adapters", help="build and validate adapter descriptors")
    ua.add_argument("--dir", required=True, help="directory of adapter descriptor JSON")
    ua.add_argument("--workdir", default=None)
    ua.add_argument("--store", default="")
    ua.add_argument("--no-tests", action="store_true", help="do not write adapter tests")
    ua.add_argument("--run-tests", action="store_true", help="run the generated tests")
    ua.add_argument("--json", action="store_true")
    ua.set_defaults(func=cmd_universal)

    # -- tool discovery (the registry's own gap, filled by searching) --- #
    ut = usub.add_parser(
        "tools",
        help="search the web for a tool the registry does not know, accept it, install it")
    utsub = ut.add_subparsers(dest="tools_command", required=True)
    uts = utsub.add_parser("search", help="search for a capability's tool (no install)")
    uts.add_argument("--capability", required=True,
                     help="ton-runtime, solana-runtime, ... or free words")
    uts.add_argument("--limit", type=int, default=5)
    uts.add_argument("--store", default="", help="proposal/overlay store root")
    uts.add_argument("--no-verify", action="store_true",
                     help="do not look up package metadata (recipes stay manual)")
    uts.add_argument("--json", action="store_true")
    uts.set_defaults(func=cmd_universal)
    uta = utsub.add_parser("accept", help="accept a searched candidate into the overlay")
    uta.add_argument("--name", required=True)
    uta.add_argument("--store", default="")
    uta.add_argument("--allow-unpinned", action="store_true",
                     help="accept a recipe that cannot pin a version (apt)")
    uta.add_argument("--json", action="store_true")
    uta.set_defaults(func=cmd_universal)
    uti = utsub.add_parser("install", help="install an accepted tool and re-resolve it")
    uti.add_argument("--name", required=True)
    uti.add_argument("--store", default="")
    uti.add_argument("--allow-unpinned", action="store_true")
    uti.add_argument("--json", action="store_true")
    uti.set_defaults(func=cmd_universal)
    utl = utsub.add_parser("list", help="accepted/installed tools in the overlay")
    utl.add_argument("--store", default="")
    utl.add_argument("--json", action="store_true")
    utl.set_defaults(func=cmd_universal)

    uap = usub.add_parser(
        "propose", help="derive an adapter descriptor draft from documentation")
    uap.add_argument("--docs", required=True,
                     help="a markdown/text file, file:PATH or https URL")
    uap.add_argument("--name", required=True, help="descriptor name")
    uap.add_argument("--ecosystem", default="unknown")
    uap.add_argument("--out", help="directory to write the draft descriptor JSON")
    uap.add_argument("--probe", action="store_true",
                     help="run the derived probe for real (PROBE_ONLY at best)")
    uap.add_argument("--json", action="store_true")
    uap.set_defaults(func=cmd_universal)

    ur = usub.add_parser("run", help="run a whole engagement, resumably")
    ur.add_argument("--bundle", required=True, help="JSON bundle of programme details")
    ur.add_argument("--source", default="", help="a local source tree instead of cloning")
    ur.add_argument("--contract", default="")
    ur.add_argument("--no-protocol", action="store_true")
    ur.add_argument("--control-source", default="",
                    help="the guarded twin's source, for the discriminating control")
    ur.add_argument("--install-tools", action="store_true",
                    help="install missing tools through the pinned recipes")
    ur.add_argument("--search-tools", action="store_true",
                    help="search the web for a tool no registry recipe covers "
                         "(proposals only; nothing is installed)")
    ur.add_argument("--allow-repo-installer", action="store_true",
                    help="consent to the repository's install.sh (runs remote installers)")
    ur.add_argument("--adapter-dir", action="append", default=[],
                    help="directory of adapter descriptors to build and validate")
    ur.add_argument("--depth", type=int, default=4)
    ur.add_argument("--time-budget", type=float, default=300.0)
    ur.add_argument("--base", default="", help="engagements root")
    ur.add_argument("--store", default="", help="capability store root")
    ur.add_argument("--no-resume", action="store_true")
    ur.add_argument("--json", action="store_true")
    ur.set_defaults(func=cmd_universal)

    ust = usub.add_parser("status", help="show a saved engagement run")
    ust.add_argument("--engagement", required=True)
    ust.add_argument("--base", default=str(Path.home() / ".blackheart" / "universal"
                                           / "engagements"))
    ust.add_argument("--json", action="store_true")
    ust.set_defaults(func=cmd_universal)

    uv = usub.add_parser("verify", help="verify the engagement and capability chains")
    uv.add_argument("--store", default="", help="capability store root")
    uv.add_argument("--base", default="", help="engagements root (default: <store>/engagements)")
    uv.add_argument("--json", action="store_true")
    uv.set_defaults(func=cmd_universal)

    ux = usub.add_parser("export-store", help="export the store with a SHA-256 manifest")
    ux.add_argument("--store", default="", help="store root to export")
    ux.add_argument("--out", required=True, help="archive path to write")
    ux.add_argument("--json", action="store_true")
    ux.set_defaults(func=cmd_universal)

    uim = usub.add_parser("import-store", help="verify and restore an exported store")
    uim.add_argument("--archive", required=True)
    uim.add_argument("--store", default="", help="store root to restore into")
    uim.add_argument("--sha256", default="", help="an independently supplied pin")
    uim.add_argument("--overwrite", action="store_true")
    uim.add_argument("--json", action="store_true")
    uim.set_defaults(func=cmd_universal)

    ura = usub.add_parser("runtimes", help="which chain runtimes this host can execute")
    urasub = ura.add_subparsers(dest="runtimes_command", required=True)
    urss = urasub.add_parser("status", help="probe every runtime")
    urss.add_argument("--chain", default="")
    urss.add_argument("--json", action="store_true")
    urss.set_defaults(func=cmd_universal)
    ursi = urasub.add_parser("install", help="install a chain runtime (pinned recipe)")
    ursi.add_argument("--chain", required=True)
    ursi.add_argument("--no-install", action="store_true",
                      help="report the command without running it")
    ursi.add_argument("--json", action="store_true")
    ursi.set_defaults(func=cmd_universal)

    w = sub.add_parser(
        "watch",
        help="hourly bounty watchtower: official policy, repositories and deployed code",
    )
    wsub = w.add_subparsers(dest="sub", required=True)

    wt = wsub.add_parser("targets", help="list the independent bounty watchlist")
    wt.add_argument("--registry", help="path to targets.json (default: package registry)")
    wt.add_argument("--write", help="write one JSON record per target into this directory")
    wt.add_argument("--json", action="store_true")
    wt.set_defaults(func=cmd_watch_targets)

    wc = wsub.add_parser("cycle", help="run one monitoring cycle (read-only)")
    wc.add_argument("--state", default="research/bounty-monitor/state",
                    help="durable state directory (default: research/bounty-monitor/state)")
    wc.add_argument("--out", default="research/bounty-monitor",
                    help="report/evidence root (default: research/bounty-monitor)")
    wc.add_argument("--registry", help="path to targets.json (default: package registry)")
    wc.add_argument("--target", action="append", dest="targets",
                    help="limit to a target slug (repeatable)")
    wc.add_argument("--skip-policy", action="store_true")
    wc.add_argument("--skip-repos", action="store_true")
    wc.add_argument("--skip-contracts", action="store_true")
    wc.add_argument("--skip-source", action="store_true",
                    help="do not fetch verified source (Sourcify) when a deployment changes")
    wc.add_argument("--dedupe", action="store_true",
                    help="run the You.com known-issue lookup for changed targets")
    wc.add_argument("--max-policy", type=int, help="cap policy pages fetched this cycle")
    wc.add_argument("--max-repos", type=int, help="cap repositories checked this cycle")
    wc.add_argument("--max-contracts", type=int, help="cap contracts checked this cycle")
    wc.add_argument("--timeout", type=int, default=25, help="per-request timeout in seconds")
    wc.add_argument("--dry-run", action="store_true",
                    help="observe and report but do not write state or reports")
    wc.add_argument("--email", action="store_true",
                    help="send the cycle report if SMTP_* secrets are configured")
    wc.add_argument("--email-to", default="", help="override MAIL_TO")
    wc.add_argument("--issue", action="store_true", help="also print a concise GitHub-issue body")
    wc.add_argument("--actions", action="store_true",
                    help="rank this cycle's leads into next actions by payoff class "
                         "(no score; gates decide eligibility)")
    wc.add_argument("--json", action="store_true")
    wc.set_defaults(func=cmd_watch_cycle)

    wp = wsub.add_parser("policy", help="check only the official policy pages")
    wp.add_argument("--state", default="research/bounty-monitor/state")
    wp.add_argument("--out", default="research/bounty-monitor")
    wp.add_argument("--registry")
    wp.add_argument("--target", action="append", dest="targets")
    wp.add_argument("--timeout", type=int, default=25)
    wp.add_argument("--dry-run", action="store_true")
    wp.add_argument("--json", action="store_true")
    wp.set_defaults(func=cmd_watch_cycle, skip_policy=False, skip_repos=True,
                    skip_contracts=True, skip_source=True, max_policy=None, max_repos=None,
                    max_contracts=None, email=False, email_to="", issue=False)

    wd = wsub.add_parser(
        "discover",
        help="find NEW candidate targets before they trend (read-only, no testing)",
    )
    wd.add_argument("--out", default="research/bounty-monitor/discovery",
                    help="report/evidence root (default: research/bounty-monitor/discovery)")
    wd.add_argument("--ledger", default="research/bounty-monitor/discovery/ledger.jsonl",
                    help="durable dedupe ledger (default under --out)")
    wd.add_argument("--registry", help="path to targets.json (default: package registry)")
    wd.add_argument("--source", action="append", dest="sources",
                    help="limit sources by name (defillama, github, feed, rss); repeatable")
    wd.add_argument("--feed", action="append", default=[],
                    help="NAME=URL for a generic JSON feed; repeatable")
    wd.add_argument("--feed-kind", default="bug_bounty",
                    choices=["audit_contest", "bug_bounty", "deployment", "protocol", "repository"])
    wd.add_argument("--feed-authorization", default="policy_required",
                    choices=["contest_rules", "policy_required", "operator_only"])
    wd.add_argument("--rss", action="append", default=[],
                    help="NAME=URL for an RSS/Atom announcement feed; repeatable")
    wd.add_argument("--rss-kind", default="audit_contest",
                    choices=["audit_contest", "bug_bounty", "deployment", "protocol", "repository"])
    wd.add_argument("--rss-authorization", default="contest_rules",
                    choices=["contest_rules", "policy_required", "operator_only"])
    wd.add_argument("--map", action="append", default=[],
                    help="FIELD=RECORD_KEY for a generic feed; repeatable")
    wd.add_argument("--max-age-days", type=int, default=45,
                    help="only consider candidates first seen within this window")
    wd.add_argument("--min-tvl", type=float, default=100_000.0,
                    help="minimum TVL for a protocol candidate (USD)")
    wd.add_argument("--min-stars", type=int, default=3,
                    help="stars a personal GitHub repository needs to count as a real "
                         "project (0 disables the filter)")
    wd.add_argument("--timeout", type=int, default=25, help="per-request timeout in seconds")
    wd.add_argument("--no-network", action="store_true",
                    help="read local files only; a remote URL is refused")
    wd.add_argument("--dry-run", action="store_true",
                    help="report but do not write the ledger or the report files")
    wd.add_argument("--json", action="store_true")
    wd.set_defaults(func=cmd_watch_discover)

    ws = wsub.add_parser("status", help="show durable state without network access")
    ws.add_argument("--state", default="research/bounty-monitor/state")
    ws.add_argument("--json", action="store_true")
    ws.set_defaults(func=cmd_watch_status)

    wst = wsub.add_parser("selftest", help="real-network smoke test (policy + GitHub + RPC)")
    wst.add_argument("--registry")
    wst.add_argument("--timeout", type=int, default=25)
    wst.add_argument("--json", action="store_true")
    wst.set_defaults(func=cmd_watch_selftest)

    sb = sub.add_parser(
        "scoreboard",
        help="the honest funnel: candidates -> submitted -> accepted -> paid",
    )
    sb.add_argument("--root", default="research/private/scoreboard",
                    help="outcome ledger directory (default: research/private/scoreboard)")
    sb.add_argument("--bounty", default="research/private/bounty",
                    help="bounty evaluation ledger directory")
    sb.add_argument("--json", action="store_true")
    sb.set_defaults(func=cmd_scoreboard)
    sbsub = sb.add_subparsers(dest="scoreboard_command")
    sbr = sbsub.add_parser("record", help="record an external outcome event")
    sbr.add_argument("--finding", required=True)
    sbr.add_argument("--program", required=True)
    sbr.add_argument("--event", required=True,
                     choices=["SUBMITTED", "ACCEPTED", "REJECTED", "PAID",
                              "DUPLICATE", "INFORMATIONAL"])
    sbr.add_argument("--amount", type=float, default=0.0)
    sbr.add_argument("--currency", default="USD")
    sbr.add_argument("--note", default="")
    sbr.add_argument("--record", default="",
                     help="candidate record (JSON): gate it before counting a "
                          "SUBMITTED event")
    sbr.add_argument("--dedupe", action="store_true",
                     help="with --record, run the live duplicate check first")
    sbr.add_argument("--no-cache", action="store_true")
    sbr.add_argument("--cache", default="")
    sbr.add_argument("--ttl", type=int, default=86400)
    sbr.add_argument("--no-fallback", dest="allow_fallback", action="store_false",
                     help="do not fall back to a keyless provider")
    sbr.add_argument("--allow-fallback", dest="allow_fallback", action="store_true",
                     help=argparse.SUPPRESS)
    sbr.set_defaults(allow_fallback=True)
    sbr.add_argument("--assume-known", action="store_true")
    sbr.set_defaults(func=cmd_scoreboard)
    sbv = sbsub.add_parser("verify", help="verify the outcome ledger's hash chain")
    sbv.set_defaults(func=cmd_scoreboard)

    o = sub.add_parser("objectives", help="generate attacker objectives")
    o.add_argument("--profile", required=True)
    o.add_argument("--out")
    o.set_defaults(func=cmd_objectives)

    c = sub.add_parser("chains", help="generate attack chains")
    c.add_argument("--profile", required=True)
    c.add_argument("--out")
    c.set_defaults(func=cmd_chains)

    prov = sub.add_parser(
        "provenance",
        help="check where a tree's dependencies come from (git, tarball, registry)")
    prov.add_argument("path", nargs="?", default=".")
    prov.add_argument("--json", action="store_true")
    prov.set_defaults(func=cmd_provenance)

    art = sub.add_parser(
        "artifact", help="sign/verify an artifact with ML-DSA-65 (never ECDSA)")
    art_sub = art.add_subparsers(dest="artifact_command")
    art_status = art_sub.add_parser("status", help="is a post-quantum library usable?")
    art_status.add_argument("--json", action="store_true")
    art_key = art_sub.add_parser("keygen", help="generate a signing key")
    art_key.add_argument("--out", default="blackheart-signing.key.json")
    art_sign = art_sub.add_parser("sign", help="sign a file")
    art_sign.add_argument("--file", required=True)
    art_sign.add_argument("--key", required=True)
    art_sign.add_argument("--out", default="")
    art_verify = art_sub.add_parser("verify", help="verify a file against its sidecar")
    art_verify.add_argument("--file", required=True)
    art_verify.add_argument("--signature", required=True)
    art.set_defaults(func=cmd_artifact, artifact_command="status")

    sem = sub.add_parser(
        "semantics",
        help="the semantics family of each engine, and whether two are distinct",
    )
    sem.add_argument("--engine")
    sem.add_argument("--producer")
    sem.add_argument("--verifier")
    sem.add_argument("--json", action="store_true")
    sem.set_defaults(func=cmd_semantics)

    sp = sub.add_parser(
        "spec", help="mine the claims a source makes and audit the derived invariants")
    sp_sub = sp.add_subparsers(dest="spec_command")
    sp_mine = sp_sub.add_parser("mine", help="list the claims the source makes")
    sp_mine.add_argument("--source", required=True)
    sp_mine.add_argument("--json", action="store_true")
    sp_val = sp_sub.add_parser(
        "validate", help="mutate the source and audit the derived invariant set")
    sp_val.add_argument("--source", required=True)
    sp_val.add_argument("--depth", type=int, default=2)
    sp_val.add_argument("--json", action="store_true")
    sp_audit = sp_sub.add_parser(
        "audit",
        help="audit one property statement before proving it (vacuous, "
             "mutation-blind, unframed)",
    )
    sp_audit.add_argument("--source", help="a .sol file, for a numeric statement")
    sp_audit.add_argument("--function", default="",
                          help="the function the numeric statement is about")
    sp_audit.add_argument("--contract", default="")
    sp_audit.add_argument("--invariant", action="append", default=[],
                          metavar="KIND:EXPR[:OTHER][:TOL]",
                          help="the statement to audit; repeatable")
    sp_audit.add_argument("--param", action="append", default=[],
                          metavar="NAME=v1,v2")
    sp_audit.add_argument("--target", default="",
                          help="a registered target instead of a source file")
    sp_audit.add_argument("--inv", default="",
                          help="the invariant id to audit on --target")
    sp_audit.add_argument("--depth", type=int, default=2)
    sp_audit.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_spec, spec_command="mine")

    pf = sub.add_parser(
        "proof",
        help="proof obligations: emit (and check, when installed) a Lean 4 statement",
    )
    pfs = pf.add_subparsers(dest="proof_command", required=True)
    pfl = pfs.add_parser(
        "lean",
        help="emit the model and its statements as a Lean 4 file with open goals",
    )
    pfl.add_argument("--source", required=True, help="a .sol file")
    pfl.add_argument("--function", required=True)
    pfl.add_argument("--contract", default="")
    pfl.add_argument("--param", action="append", default=[],
                     help="NAME=v1,v2 (repeatable)")
    pfl.add_argument("--invariant", action="append", default=[],
                     help="KIND:EXPR[:OTHER][:TOL] (repeatable)")
    pfl.add_argument("--wrap", action="store_true")
    pfl.add_argument("--out", default="", help="write the Lean file here")
    pfl.add_argument("--json", action="store_true")
    pfl.set_defaults(func=cmd_proof, proof_action="lean")

    rp = sub.add_parser(
        "repro",
        help="proof-carrying reproduction: record the exact commands, inputs and "
             "environment, and re-check them",
    )
    rps = rp.add_subparsers(dest="repro_command", required=True)
    rpw = rps.add_parser("write", help="record a reproduction artifact")
    rpw.add_argument("--name", required=True)
    rpw.add_argument("--verdict", required=True,
                     help="the verdict the reproduction establishes")
    rpw.add_argument("--command", action="append", default=[],
                     help="an argv as a JSON array (or a shell-quoted string); "
                          "no shell is used; repeatable")
    rpw.add_argument("--expect", default="",
                     help="a string every command must print")
    rpw.add_argument("--input", action="append", default=[],
                     help="a file the reproduction depends on; its digest is "
                          "recorded; repeatable")
    rpw.add_argument("--out", required=True)
    rpw.set_defaults(func=cmd_repro, repro_action="write")
    rpv = rps.add_parser("verify", help="re-check a recorded artifact")
    rpv.add_argument("artifact")
    rpv.add_argument("--json", action="store_true")
    rpv.set_defaults(func=cmd_repro, repro_action="verify")

    lf = sub.add_parser(
        "lift",
        help="lift runtime bytecode to the IR, and verify the lift against the machine",
    )
    lf.add_argument("--code", help="runtime bytecode, hex")
    lf.add_argument("--address", help="read the runtime code of a deployed address")
    lf.add_argument("--rpc", help="RPC for --address")
    lf.add_argument("--samples", type=int, default=12)
    lf.add_argument("--seed", type=int, default=7)
    lf.add_argument("--out", help="write the lift report JSON here")
    lf.add_argument("--json", action="store_true")
    lf.set_defaults(func=cmd_lift)

    sc = sub.add_parser(
        "scorecard",
        help="the rating: nine dimensions of measured evidence, weighted and printed",
    )
    sc.add_argument("--benchmark", help="benchmark scorecard JSON to read")
    sc.add_argument("--findings-dir", help="findings repository to read")
    sc.add_argument("--lift", help="lift report JSON to read")
    sc.add_argument("--json", action="store_true", help="emit the rating as JSON")
    sc.add_argument("--record", action="store_true",
                    help="append the rating to the tamper-evident history")
    sc.add_argument("--history", default="research/private/rating.jsonl")
    sc.set_defaults(func=cmd_scorecard)

    cap = sub.add_parser(
        "capability",
        help="what the engine can and cannot do, and the gaps found in the last missions",
    )
    cap.add_argument("--json", action="store_true", help="emit the matrix as JSON")
    cap.add_argument(
        "--rank", action="store_true",
        help="rank the capabilities by what blocks the goal, with what is lacking")
    cap.set_defaults(func=cmd_capability)

    lang = sub.add_parser(
        "languages",
        help="the one language boundary: every language, its tier, model and limitation",
    )
    lang.add_argument("--json", action="store_true", help="emit the registry as JSON")
    lang.add_argument(
        "--tier",
        choices=("EXECUTABLE", "REPRO_ONLY", "LEADS_ONLY", "INFRA"),
        help="show only the languages at one tier",
    )
    lang.set_defaults(func=cmd_languages)

    tx = sub.add_parser(
        "taxonomy",
        help="the bug-class ledger: every attack type, what opens it, and every gap",
    )
    tx.add_argument("--json", action="store_true", help="emit the ledger as JSON")
    tx.add_argument("--check", action="store_true",
                    help="exit 1 if the bug-class ledger is inconsistent")
    tx.add_argument("--gaps", action="store_true",
                    help="list only the named gaps, with the next action to open each")
    tx.add_argument("--section", choices=tuple("ABCDEFGHI"),
                    help="show only one section of the master list")
    tx.add_argument("--status",
                    choices=("MODELLED", "LEAD", "NAMED_GAP", "OUT_OF_SCOPE"),
                    help="show only classes at one status")
    tx.add_argument("--out-of-scope", action="store_true",
                    help="list the classes that need a trusted-party adversary, "
                         "with where each belongs")
    tx.add_argument("--reconcile", action="store_true",
                    help="place every technique a live incident corpus names against "
                         "this ledger; a class it does not place is a gap (exit 2)")
    tx.add_argument("--url", default="",
                    help="reconcile against this incident JSON feed (default: the "
                         "shipped snapshot; --offline reads the cache only)")
    tx.set_defaults(func=cmd_taxonomy)

    ck = sub.add_parser(
        "check",
        help="executable checks for classes an invariant model cannot express "
             "(read-what-you-sign, chain truth, metadata, DNS, Solana transaction, "
             "prompt boundary, ZK ceremony)",
    )
    cks = ck.add_subparsers(dest="check_action")
    cks.add_parser("list", help="list every registered check").set_defaults(func=cmd_check)

    ck_evm = cks.add_parser("rwys-evm", help="compare EVM calldata to a declared intent")
    ck_evm.add_argument("--calldata", required=True)
    ck_evm.add_argument("--intent", required=True, help="JSON intent file")
    ck_evm.add_argument("--json", action="store_true")
    ck_evm.set_defaults(func=cmd_check)

    ck_sol = cks.add_parser("rwys-solana",
                            help="compare a base64 legacy transaction to a declared intent")
    ck_sol.add_argument("--transaction", required=True, help="base64 legacy transaction")
    ck_sol.add_argument("--intent", required=True, help="JSON intent file")
    ck_sol.add_argument("--json", action="store_true")
    ck_sol.set_defaults(func=cmd_check)

    ck_truth = cks.add_parser("chain-truth",
                              help="the same read from two independent endpoints must agree")
    ck_truth.add_argument("--endpoint", action="append", required=True)
    ck_truth.add_argument("--method", default="eth_blockNumber")
    ck_truth.add_argument("--json", action="store_true")
    ck_truth.set_defaults(func=cmd_check)

    ck_meta = cks.add_parser("metadata-integrity",
                             help="fetched metadata content must match its on-chain hash")
    ck_meta.add_argument("--hash", required=True, help="the hash the token commits to")
    ck_meta.add_argument("--file", required=True, help="the fetched metadata file")
    ck_meta.add_argument("--json", action="store_true")
    ck_meta.set_defaults(func=cmd_check)

    ck_dns = cks.add_parser("dns-integrity",
                            help="a frontend domain's DNSSEC / CAA / address posture")
    ck_dns.add_argument("--domain", required=True)
    ck_dns.add_argument("--json", action="store_true")
    ck_dns.set_defaults(func=cmd_check)

    ck_tx = cks.add_parser("solana-txcheck",
                           help="a Solana transaction plan: ALT freeze, signer supply, size")
    ck_tx.add_argument("--plan", required=True, help="JSON plan file")
    ck_tx.add_argument("--json", action="store_true")
    ck_tx.set_defaults(func=cmd_check)

    ck_prompt = cks.add_parser("prompt-boundary",
                               help="untrusted content must be framed before a prompt")
    ck_prompt.add_argument("--file", required=True, help="the prompt template")
    ck_prompt.add_argument("--json", action="store_true")
    ck_prompt.set_defaults(func=cmd_check)

    ck_zk = cks.add_parser("zk-ceremony",
                           help="a verifying key must carry the ceremony that produced it")
    ck_zk.add_argument("--dir", required=True)
    ck_zk.add_argument("--json", action="store_true")
    ck_zk.set_defaults(func=cmd_check)

    lim = sub.add_parser(
        "limits",
        help="every way the engine can miss a bug (the universal blind-spot ledger)",
    )
    lim.add_argument("--json", action="store_true", help="emit the ledger as JSON")
    lim.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if the blind-spot taxonomy is inconsistent or incomplete",
    )
    lim.set_defaults(func=cmd_limits)

    rstr = sub.add_parser(
        "restrictions",
        help="the operating restrictions, each bound to the code that enforces it",
    )
    rstr.add_argument("--json", action="store_true", help="emit JSON")
    rstr.add_argument(
        "--check", action="store_true",
        help="fail if a restriction names an enforcement point that is not on disk")
    rstr.add_argument("--write", metavar="PATH",
                      help="write the generated document to PATH")
    rstr.set_defaults(func=cmd_restrictions)

    cmp = sub.add_parser(
        "completeness",
        help="which ways this target can still be missed, and whether a negative is admissible",
    )
    cmp.add_argument("path", help="a source file or a directory")
    cmp.add_argument("--language", choices=["auto", "solidity", "rust", "vyper", "go",
                                            "java"], default="auto")
    cmp.add_argument("--allow-unscanned", action="append", default=[],
                     dest="allow_unscanned", metavar="LANG")
    cmp.add_argument("--json", action="store_true", help="emit the report as JSON")
    cmp.add_argument("--search", action="store_true",
                     help="also run the bounded-exhaustive certifier")
    cmp.add_argument("--depth", type=int, default=2,
                     help="certifier depth when --search is set (default 2)")
    cmp.add_argument("--deepen", type=int, default=0, metavar="K",
                     help="re-run the certifier at depth+K to classify unexercised "
                          "branches as depth-limited or unreached")
    cmp.add_argument("--no-state-dedup", action="store_true",
                     help="enumerate every sequence instead of deduplicating "
                          "states (default: dedup, which can close the state space)")
    cmp.add_argument("--triage", metavar="FILE",
                     help="JSON lead adjudications: {lead_id: PROVEN|DISMISSED}")
    cmp.add_argument("--require-triage", action="store_true",
                     help="a lead with no adjudication keeps the gate open")
    cmp.add_argument("--exec-record", metavar="FILE", dest="exec_record",
                     help="a JSON execution record (evm-exec / poc run) to feed "
                          "the execution dimension; a local-model run stays open")
    cmp.add_argument("--symbolic", action="store_true",
                     help="also run the source-level symbolic executor")
    cmp.add_argument("--symbolic-paths", type=int, default=2000,
                     dest="symbolic_paths",
                     help="symbolic path budget when --symbolic is set (default 2000)")
    cmp.set_defaults(func=cmd_completeness)

    dfl = sub.add_parser(
        "dataflow",
        help="SSA-lite whole-program taint/dataflow over Solidity source",
    )
    dfl.add_argument("path", help="a .sol file or a directory")
    dfl.add_argument("--contract", default="", help="restrict to one contract")
    dfl.add_argument("--limit", type=int, default=50, help="flows to print")
    dfl.add_argument("--json", action="store_true")
    dfl.add_argument("--out")
    dfl.set_defaults(func=cmd_dataflow)

    mg = sub.add_parser(
        "model-gaps",
        help="rank the model's unmodelled constructs by the bug classes they blind",
    )
    mg.add_argument("path", help="a source tree to profile")
    mg.add_argument("--contract", default="", help="profile one contract")
    mg.add_argument("--limit", type=int, default=0,
                    help="profile at most this many contracts (0 = the whole "
                         "tree; a truncated profile fails closed)")
    mg.add_argument("--fetch-deps", action="store_true",
                    help="materialise the tree's pinned git submodules (https-only) "
                         "before profiling, so inherited bases resolve for real")
    mg.add_argument("--json", action="store_true")
    mg.add_argument("--escalate", action="store_true",
                    help="install what can be installed and run the engines the "
                         "unmodelled constructs map to (never a finding, always a "
                         "recorded attempt)")
    mg.add_argument("--install", action="store_true",
                    help="with --escalate: install the missing tools through the "
                         "repository's own pinned installers first")
    mg.add_argument("--compatibility", default="",
                    help="with --escalate: the compatibility record that admits "
                         "this tree (no record means no engine is invoked)")
    mg.add_argument("--component", default="",
                    help="with --escalate: the target component the record names "
                         "(the gate binds a record to the component it verified)")
    mg.add_argument("--repository", default="",
                    help="with --escalate: the repository the record was verified "
                         "against")
    mg.add_argument("--commit", default="",
                    help="with --escalate: the commit the record was verified at")
    mg.set_defaults(func=cmd_model_gaps)
    ds = sub.add_parser(
        "depth-scan",
        help="measure the deepest layer BLACKHEART can run on each chain in a tree",
    )
    ds.add_argument("source", help="a source tree to measure")
    ds.add_argument("--json", action="store_true")
    ds.set_defaults(func=cmd_depth_scan)
    si = sub.add_parser(
        "selfimprove",
        help="install a chain's missing tools and scaffold its missing model, unattended",
    )
    si.add_argument("source", help="a source tree the engagement is working on")
    si.add_argument("--apply", action="store_true", help="act, not just plan")
    si.add_argument("--authorized-by", default="",
                    help="the operator's name; required with --apply (the only gate)")
    si.add_argument("--allow-remote-installer", action="store_true",
                    help="also permit a remote installer pipe (recorded as its own consent)")
    si.add_argument("--root", default="", help="checkout to scaffold into (default: .)")
    si.set_defaults(func=cmd_selfimprove)
    fn = sub.add_parser(
        "funnel",
        help="measure what a tree's model read and what it derived from it",
    )
    fn.add_argument("--source", required=True, help="a source tree to measure")
    fn.add_argument("--contract", default="", help="measure one contract")
    fn.add_argument("--max-contracts", type=int, default=0,
                    help="measure at most this many contracts (0 = the whole "
                         "tree; a truncated measurement fails closed)")
    fn.add_argument("--no-compose", action="store_true",
                    help="skip the composed protocol pass (single-contract "
                         "properties only)")
    fn.add_argument("--deep", action="store_true",
                    help="also run the source pipeline and report its verdict, "
                         "witness and reproduction (never an upgrade)")
    fn.add_argument("--json", action="store_true")
    fn.set_defaults(func=cmd_funnel)

    bs = sub.add_parser(
        "blindspot",
        help="fuzz the functions the source model cannot read, against a control",
    )
    bs.add_argument("--source", required=True, help="the source tree to target")
    bs.add_argument("--contract", default="", help="restrict to one contract")
    bs.add_argument("--limit", type=int, default=200,
                    help="profile at most this many contracts (default 200)")
    bs.add_argument("--target-code", default="",
                    help="target runtime bytecode (hex string or file)")
    bs.add_argument("--control-code", default="",
                    help="guarded control runtime bytecode (hex string or file)")
    bs.add_argument("--budget", type=int, default=64,
                    help="calldata seeds per blind region (default 64)")
    bs.add_argument("--total", type=int, default=512,
                    help="cap on the whole calldata plan (default 512)")
    bs.add_argument("--seed", type=int, default=0)
    bs.add_argument("--json", action="store_true")
    bs.set_defaults(func=cmd_blindspot)

    ing = sub.add_parser(
        "ingest",
        help="scan a Solidity or Rust/Substrate tree into an attack surface and candidate leads",
    )
    ing.add_argument("path", help="a .sol file or a directory to scan")
    ing.add_argument("--json", action="store_true", help="emit the surface and leads as JSON")
    ing.add_argument("--language", choices=["auto", "solidity", "rust", "vyper", "go",
                                            "java", "php", "csharp", "ruby"], default="auto",
                     help="which scanner to use; auto decides from the tree (default)")
    ing.add_argument("--allow-unscanned", action="append", default=[],
                     metavar="LANG",
                     help="record an explicit partial-coverage exception for LANG "
                          "(repeatable; never a clean-coverage claim)")
    ing.add_argument("--program-id", action="append", default=[], metavar="ID",
                     help="with --language rust: keep only the program crates whose "
                          "declare_id! is ID (repeatable); every other program crate "
                          "is named in the report as excluded, never silently dropped")
    ing.add_argument("--fetch-deps", action="store_true",
                     help="materialise the tree's pinned git submodules (https-only) "
                          "before scanning, so inherited bases resolve for real")
    ing.add_argument("--provision", action="store_true",
                     help="plan the verified toolchain the detected stack needs")
    ing.add_argument("--install-tools", action="store_true",
                     help="with --provision, install the missing tools through the "
                          "repository's own pinned installers (fail-closed)")
    ing.add_argument("--out", help="write surface.md (or surface.json) into this directory")
    ing.add_argument("--synthesize", action="store_true",
                     help="build an executable model from each contract and certify it")
    ing.add_argument("--coverage", action="store_true",
                     help="emit the model-coverage ledger for each synthesized contract")
    ing.add_argument("--depth", type=int, default=3,
                     help="certifier depth for --synthesize (default 3)")
    ing.add_argument("--solc-version", default="",
                     help="compiler version for wrapping semantics when the source "
                          "declares no pragma (e.g. 0.4.24)")
    ing.add_argument("--symbolic", action="store_true",
                     help="with --synthesize, ask symbolic reachability per operation")
    ing.add_argument("--symbolic-depth", type=int, default=0,
                     help="reachability depth (default: --depth)")
    ing.add_argument("--symbolic-paths", type=int, default=1000,
                     help="reachability path budget (default 1000)")
    ing.add_argument("--smt", action="store_true",
                     help="with --symbolic, use the optional Z3 backend when installed")
    ing.add_argument("--exec", action="store_true",
                     help="with --synthesize, render the best certified witness as a Foundry "
                          "test and run it behind --compatibility (execution-grade evidence; "
                          "a PASS is a reproduction, never an upgrade of the model verdict)")
    ing.add_argument("--poc-timeout", type=int, default=600,
                     help="timeout in seconds for each --exec Foundry run (default 600)")
    ing.add_argument("--ir", action="store_true",
                     help="compile the file and attach the compiler-grade IR/callgraph")
    ing.add_argument("--solc", default="solc", help="solc binary for --ir")
    ing.add_argument("--include", action="append", default=[],
                     help="solc --include-path for --ir (repeatable)")
    ing.add_argument("--remapping", action="append", default=[],
                     help="solc remapping for --ir (repeatable)")
    ing.add_argument("--compile", action="store_true",
                     help="compile with forge/solc and emit the ABI-derived model "
                          "(requires --compatibility)")
    ing.add_argument("--compatibility", metavar="RECORD",
                     help="compatibility record (JSON path) required for --compile")
    ing.add_argument("--target-component", default="",
                     help="component name for the compatibility binding (default: path name)")
    ing.add_argument("--repository", default="",
                     help="repository the compatibility record is bound to")
    ing.add_argument("--commit", default="",
                     help="commit the compatibility record is bound to")
    ing.set_defaults(func=cmd_ingest)

    sm = sub.add_parser(
        "synthesis-metric",
        help="measure how much of a Solidity corpus the statement synthesiser models",
    )
    sm.add_argument("path", help="a .sol file or a directory to measure")
    sm.add_argument("--exclude", action="append", default=[], metavar="DIR",
                    help="extra directory name to skip (repeatable)")
    sm.add_argument("--max-files", type=int, default=None,
                    help="cap the number of files read")
    sm.add_argument("--worst", type=int, default=10,
                    help="how many worst-modelled files to list (default 10)")
    sm.add_argument("--json", action="store_true")
    sm.set_defaults(func=cmd_synthesis_metric)

    ext = sub.add_parser(
        "external",
        help="run registered external security tools behind the gate (fail-closed)",
    )
    ext.add_argument("--list", action="store_true", help="list registered tools")
    ext.add_argument("--doctor", action="store_true",
                     help="per tool: installed / missing / manual")
    ext.add_argument("--run", metavar="TOOL", help="run a registered tool against --target")
    ext.add_argument("--target", default="", help="the target path or URL for --run")
    ext.add_argument("--compatibility", metavar="RECORD",
                     help="compatibility record (required for --run)")
    ext.add_argument("--repository", default="")
    ext.add_argument("--commit", default="")
    ext.add_argument("--timeout", type=int, default=300,
                     help="seconds for the tool run (default 300)")
    ext.add_argument("--to-hypotheses", action="store_true",
                     help="with --run, promote parsed leads to grounded hypotheses "
                          "(candidates, never findings)")
    ext.add_argument("--component", default="",
                     help="component the leads ground to (for --to-hypotheses)")
    ext.add_argument("--to-target", action="store_true",
                     help="with --to-hypotheses, synthesize each promoted component into "
                          "a certifiable Target (model-level, not a finding)")
    ext.add_argument("--certify", action="store_true",
                     help="with --to-target, also run the certifier (model-level)")
    ext.add_argument("--depth", type=int, default=4,
                     help="certifier search depth for --certify (default 4)")
    ext.add_argument("--poc", action="store_true",
                     help="with --to-target --certify, render+run a Foundry reproduction "
                          "of each certified witness (fail-closed; needs --compatibility)")
    ext.add_argument("--poc-timeout", type=int, default=600,
                     help="seconds for the Foundry PoC run (default 600)")
    ext.add_argument("--record-finding", action="store_true",
                     help="with --poc, record each PASS reproduction in the findings "
                          "repository (STRONGLY_SUPPORTED until independently verified)")
    ext.add_argument("--findings-dir", default="research/private/findings")
    ext.add_argument("--evidence-dir", default="research/private/evidence")
    ext.add_argument("--reviewer", default="",
                     help="reviewer identity for the finding record")
    ext.add_argument("--verification-result", default="",
                     help="the independent review's result (needed to CONFIRM)")
    ext.add_argument("--independent", action="store_true",
                     help="record the review as INDEPENDENT_MODEL provenance")
    ext.add_argument("--json", action="store_true")
    ext.set_defaults(func=cmd_external)

    ars = sub.add_parser(
        "arsenal",
        help="plan/run the language scanners over any source tree (leads only)")
    ars.add_argument("action", nargs="?", choices=("plan", "run"), default="plan")
    ars.add_argument("target", help="the source tree to inventory and scan")
    ars.add_argument("--compatibility", metavar="RECORD",
                     help="compatibility record (required for run)")
    ars.add_argument("--repository", default="")
    ars.add_argument("--commit", default="")
    ars.add_argument("--out", default="",
                     help="output directory (default: <target>/.blackheart-arsenal)")
    ars.add_argument("--timeout", type=int, default=300,
                     help="seconds per tool (default 300)")
    ars.add_argument("--json", action="store_true")
    ars.set_defaults(func=cmd_arsenal)

    scn = sub.add_parser(
        "scan",
        help="scan any source tree with the in-engine rule packs (leads only)")
    scn.add_argument("target", help="the source tree to scan")
    scn.add_argument("--json", action="store_true")
    scn.add_argument("--fail-on-lead", action="store_true",
                     help="exit 1 when any lead is found (for CI)")
    scn.add_argument("--fail-on-severity",
                     choices=("info", "low", "medium", "high", "critical"),
                     metavar="LEVEL",
                     help="exit 1 when any lead is at or above LEVEL (for CI)")
    scn.add_argument("--allow-unscanned", action="append", default=[],
                     metavar="LANG",
                     help="record an explicit partial exception for LANG (repeatable)")
    scn.add_argument("--language", action="append", default=[], metavar="LANG",
                     help="scan only this language (repeatable)")
    scn.add_argument("--sarif", metavar="PATH",
                     help="write SARIF 2.1.0 (use '-' for stdout)")
    scn.add_argument("--checkpoint", metavar="PATH",
                     help="per-file JSONL checkpoint for a large tree")
    scn.add_argument("--resume", action="store_true",
                     help="reuse unchanged files from --checkpoint")
    scn.set_defaults(func=cmd_scan)

    sem = sub.add_parser(
        "code-query",
        help="typed semantic queries over a tree's model (writers/readers/callers/"
             "callees/guards/types)")
    sem.add_argument("source", help="source tree or one file")
    sem.add_argument("--query", choices=("writers", "readers", "callers", "callees",
                                         "guards", "types", "unmodelled"),
                     help="ask one question (omit to dump the index)")
    sem.add_argument("--name", help="state variable, function or contract the query names")
    sem.add_argument("--limit", type=int, default=200,
                     help="cap on files read (default 200; the summary prints the count)")
    sem.add_argument("--json", action="store_true")
    sem.set_defaults(func=cmd_code_query)

    rch = sub.add_parser(
        "reachability",
        help="triage a tree's flagged code by remote reachability (any supported language)")
    rch.add_argument("target", help="the source tree (or a single file)")
    rch.add_argument("--language", default="", metavar="LANG",
                     help="force the language: go/rust/java/csharp/php/vyper/solidity")
    rch.add_argument("--json", action="store_true")
    rch.set_defaults(func=cmd_reachability)

    mcp = sub.add_parser(
        "mcp", help="read-only MCP server study (authorization-gated)")
    mcpsub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcps = mcpsub.add_parser(
        "study", help="read OAuth metadata, CORS and tools/list; never calls a tool")
    mcps.add_argument("--url", required=True, help="the MCP endpoint URL")
    mcps.add_argument("--authorization", required=True,
                      help="operator authorization JSON (program, authorized_by, in_scope)")
    mcps.add_argument("--timeout", type=float, default=10.0,
                      help="seconds per request (default 10)")
    mcps.add_argument("--json", action="store_true")
    mcps.set_defaults(func=cmd_mcp)
    mcpp = mcpsub.add_parser(
        "probe", help="call one listed read-only tool, explicitly authorized")
    mcpp.add_argument("--url", required=True, help="the MCP endpoint URL")
    mcpp.add_argument("--authorization", required=True,
                      help="operator authorization JSON (program, authorized_by, in_scope)")
    mcpp.add_argument("--token-env", default="BLACKHEART_MCP_TOKEN",
                      help="environment variable holding the bearer token")
    mcpp.add_argument("--tool", required=True, help="the listed tool to call")
    mcpp.add_argument("--arg", action="append", default=[], metavar="KEY=VALUE",
                      help="a tool argument (repeatable)")
    mcpp.add_argument("--allow-tool-call", action="store_true",
                      help="explicitly allow the one tools/call")
    mcpp.add_argument("--timeout", type=float, default=10.0)
    mcpp.add_argument("--json", action="store_true")
    mcpp.set_defaults(func=cmd_mcp)
    mcpf = mcpsub.add_parser(
        "fixture",
        help="live-validate the three authorization classes on a local server")
    mcpf.add_argument("--json", action="store_true")
    mcpf.set_defaults(func=cmd_mcp, mcp_command="fixture")

    frp = sub.add_parser(
        "fork-repro",
        help="run declarative reproduction specs on a fork and their patched control")
    frp.add_argument("--case", action="append", default=[], metavar="ID",
                     help="run only this corpus case (repeatable)")
    frp.add_argument("--list", action="store_true", help="list the corpus cases")
    frp.add_argument("--spec", action="append", default=[], metavar="PATH",
                     help="run an external JSON spec (repeatable); the spec is data")
    frp.add_argument("--authorization", metavar="FILE",
                     help="authorization record for an external spec; required, "
                          "because a spec may name a third-party target")
    frp.add_argument("--asset", help="asset the authorization is checked against "
                                     "(default: the spec's vulnerable address, else the spec path)")
    frp.add_argument("--rpc", help="fork RPC; defaults to $BLACKHEART_ETH_RPC, then discovery")
    frp.add_argument("--block", type=int, help="pin the fork block")
    frp.add_argument("--limit", type=int, help="run at most N cases")
    frp.add_argument("--json", action="store_true")
    frp.set_defaults(func=cmd_fork_repro)

    fh = sub.add_parser(
        "fork-harness",
        help="generate a Foundry fork harness from a deployed contract ABI")
    fh.add_argument("--abi", required=True, help="ABI JSON (artifact or array)")
    fh.add_argument("--address", required=True, help="deployed target address")
    fh.add_argument("--chain-id", type=int, default=1)
    fh.add_argument("--contract", default="Target")
    fh.add_argument("--rpc-env", default="RPC_URL")
    fh.add_argument("--out", help="write the generated .t.sol here")
    fh.set_defaults(func=cmd_fork_harness)

    aht = sub.add_parser(
        "autohunt",
        help="autonomous hunt across in-scope targets; stop only for a human reviewer")
    aht.add_argument("--targets", help="JSON list of in-scope targets "
                     "(component, path, repository, commit, compatibility)")
    aht.add_argument("--policy", help="normalized program policy JSON for the bounty gate")
    aht.add_argument("--program", default="", help="program name")
    aht.add_argument("--scanner", default="semgrep", help="external scanner to run per target")
    aht.add_argument("--poc", action="store_true",
                     help="render+run a Foundry PoC per model violation")
    aht.add_argument("--depth", type=int, default=4)
    aht.add_argument("--poc-timeout", type=int, default=600)
    aht.add_argument("--findings-dir", default="research/private/findings")
    aht.add_argument("--evidence-dir", default="research/private/evidence")
    aht.add_argument("--reviewer", default="")
    aht.add_argument("--verification-result", default="")
    aht.add_argument("--independent", action="store_true")
    aht.add_argument("--max-targets", type=int, default=0)
    aht.add_argument("--max-runtime", type=float, default=0.0)
    aht.add_argument("--no-stop-on-review", action="store_true",
                     help="collect every reviewable candidate instead of stopping at the first")
    aht.add_argument("--json", action="store_true")
    aht.set_defaults(func=cmd_autohunt)

    imp = sub.add_parser(
        "impact",
        help="pre-surface impact triage: is a claim even a security issue?")
    imp.add_argument("--impact", required=True, help="the claimed impact (plain text)")
    imp.add_argument("--surface", default="contract",
                     help="contract|on-chain|off-chain|api|http|config|...")
    imp.add_argument("--identifiers", nargs="*",
                     help="the two identifiers a 'differs' claim compares")
    imp.add_argument("--outcome", default="", help="explicit attacker outcome, if known")
    imp.add_argument("--json", action="store_true")
    imp.set_defaults(func=cmd_impact)

    agt = sub.add_parser(
        "agent",
        help="human research loop: see every stack, hunt modelled ones, never lie")
    agt.add_argument("path", help="target source tree")
    agt.add_argument("--policy", help="normalized program policy JSON (optional)")
    agt.add_argument("--program", default="", help="program name (optional)")
    agt.add_argument("--repository", default="", help="repository the record is bound to")
    agt.add_argument("--commit", default="", help="commit the record is bound to")
    agt.add_argument("--compatibility", default="", help="validated compatibility record")
    agt.add_argument("--scanner", default="semgrep")
    agt.add_argument("--poc", action="store_true")
    agt.add_argument("--max-targets", type=int, default=0)
    agt.add_argument("--json", action="store_true")
    agt.set_defaults(func=cmd_agent)

    drv = sub.add_parser(
        "drive",
        help="self-directed loop: observe, certify, interrogate, ideate, plan, act "
             "(decides the next step itself)")
    drv.add_argument("path", nargs="?", help="target source tree or file")
    drv.add_argument("--budget", type=int, default=20,
                     help="how many plan actions to act on")
    drv.add_argument("--poc", action="store_true",
                     help="render and run a PoC for a witness")
    drv.add_argument("--protocol", action="store_true",
                     help="compose every recovered contract into one target")
    drv.add_argument("--depth", type=int, default=4, help="certifier depth")
    drv.add_argument("--iterate", type=int, default=1,
                     help="keep going deeper on open leads, up to N rounds")
    drv.add_argument("--profile", choices=("", "opportunist", "organized", "state-grade"),
                     default="",
                     help="condition the certifier with an adversary profile")
    drv.add_argument("--actor", default="",
                     help="the adversary's name (default: detect attacker, else the sole actor)")
    drv.add_argument("--findings", default="research/private/findings")
    drv.add_argument("--evidence", default="research/private/evidence")
    drv.add_argument("--tx", default="",
                     help="replay one transaction read-only instead of a tree")
    drv.add_argument("--rpc", default=None, help="RPC endpoint for --tx")
    drv.add_argument("--chain", default="mainnet", help="chain for --tx")
    drv.add_argument("--decompiled", default="",
                     help="a decompiler's text output to surface instead")
    drv.add_argument("--no-research", action="store_true",
                     help="skip the automatic adversarial campaign run after modelling")
    drv.add_argument("--research-budget", type=int, default=200_000,
                     help="search budget for the automatic adversarial campaign")
    drv.add_argument("--frontend", default="",
                     help="a dApp frontend tree (JS/TS/HTML) whose transaction/"
                          "signature construction is analysed for the "
                          "'alter transactions' class (default: the target path)")
    drv.add_argument("--json", action="store_true")
    drv.set_defaults(func=cmd_drive)

    aut = sub.add_parser("autonomy", help="run an authorized mission across a scope")
    aut.add_argument("--spec", required=True, help="mission spec (JSON)")
    aut.add_argument("--compatibility", metavar="RECORD",
                     help="compatibility record (JSON path)")
    aut.add_argument("--json", action="store_true")
    aut.set_defaults(func=cmd_autonomy)

    itg = sub.add_parser(
        "interrogate",
        help="derive the claims the code makes and try to falsify each one",
    )
    itg.add_argument("path", help="a .sol/.rs file or a directory to interrogate")
    itg.add_argument("--language", choices=["auto", "solidity", "rust", "vyper", "go",
                                               "java", "php", "csharp", "ruby"], default="auto",
                     help="which scanner to use; auto decides from the tree (default)")
    itg.add_argument("--allow-unscanned", action="append", default=[],
                     metavar="LANG",
                     help="record an explicit partial-coverage exception for LANG "
                          "(repeatable; never a clean-coverage claim)")
    itg.add_argument("--json", action="store_true", help="emit the ledger as JSON")
    itg.add_argument("--out", help="write interrogation.md (or .json) into this directory")
    itg.set_defaults(func=cmd_interrogate)

    dos = sub.add_parser(
        "dossier",
        help="one explorable view of a project: surface, leads, claims, flows, blind spots",
    )
    dos.add_argument("path", help="a source file or a directory")
    dos.add_argument("--language", choices=["auto", "solidity", "rust", "vyper", "go"],
                     default="auto",
                     help="which scanner to use; auto decides from the tree (default)")
    dos.add_argument("--allow-unscanned", action="append", default=[],
                     metavar="LANG",
                     help="record an explicit partial-coverage exception for LANG "
                          "(repeatable; never a clean-coverage claim)")
    dos.add_argument("--json", action="store_true", help="emit the dossier as JSON")
    dos.add_argument("--out", help="write dossier.md (or dossier.json) into this directory")
    dos.set_defaults(func=cmd_dossier)

    au = sub.add_parser(
        "audit",
        help="audit-report coverage: what the audit read, and what it left unread",
    )
    aus = au.add_subparsers(dest="sub", required=True)
    auc = aus.add_parser(
        "coverage",
        help="map an audit report onto the surface and rank the unaudited reachable surface",
    )
    auc.add_argument("path", help="a .sol file or a directory")
    auc.add_argument("--audit", required=True, help="audit report file (JSON or Markdown)")
    auc.add_argument("--language", choices=["auto", "solidity", "vyper", "rust", "go"],
                     default="auto", help="which scanner to use (default: auto)")
    auc.add_argument("--allow-unscanned", action="append", default=[],
                     metavar="LANG", help="record a partial-coverage exception (repeatable)")
    auc.add_argument("--json", action="store_true", help="emit the coverage map as JSON")
    auc.add_argument("--out", help="write audit-coverage.md (or .json) into this directory")
    auc.set_defaults(func=cmd_audit_coverage)

    dbg = sub.add_parser(
        "debug",
        help="read-only transaction replay and call tree",
    )
    dbs = dbg.add_subparsers(dest="sub", required=True)
    dbt = dbs.add_parser(
        "tx",
        help="fetch a transaction, trace it and render the call tree",
    )
    dbt.add_argument("hash", help="transaction hash (0x...)")
    dbt.add_argument("--rpc", help="RPC URL (default: resolved from --chain)")
    dbt.add_argument("--chain", default="mainnet", help="chain name or id (default: mainnet)")
    dbt.add_argument("--abi", help="ABI JSON file used to decode calldata")
    dbt.add_argument("--timeout", type=int, default=20, help="RPC timeout in seconds")
    dbt.add_argument("--json", action="store_true", help="emit the replay as JSON")
    dbt.add_argument("--out", help="write debug-tx.md (or .json) into this directory")
    dbt.set_defaults(func=cmd_debug_tx)

    dtr = dbs.add_parser(
        "trace",
        help="trace one message on the local EVM (offline, no RPC)",
    )
    dtr.add_argument("--code", required=True,
                     help="runtime bytecode (0x hex) or a file holding it")
    dtr.add_argument("--calldata", default="",
                     help="calldata (0x hex) or a file holding it")
    dtr.add_argument("--caller", default="0xa11ce",
                     help="caller address (default 0xa11ce)")
    dtr.add_argument("--value", default="0", help="msg.value in wei (default 0)")
    dtr.add_argument("--gas", default="1000000", help="gas limit (default 1000000)")
    dtr.add_argument("--pcs", action="store_true",
                     help="collect executed program counters")
    dtr.add_argument("--json", action="store_true", help="emit the trace as JSON")
    dtr.add_argument("--out", help="write trace.md (or .json) into this directory")
    dtr.set_defaults(func=cmd_debug_trace)

    exp = sub.add_parser(
        "explore",
        help="interactive shell over a project's recovered surface (or --query for one shot)",
    )
    exp.add_argument("path", help="a source file or a directory")
    exp.add_argument("--language", choices=["auto", "solidity", "rust", "vyper", "go"],
                     default="auto", help="which scanner to use (default: auto)")
    exp.add_argument("--allow-unscanned", action="append", default=[],
                     metavar="LANG", help="record a partial-coverage exception (repeatable)")
    exp.add_argument("--query", help="run one query and exit (non-interactive)")
    exp.set_defaults(func=cmd_explore)

    f = sub.add_parser("fuzz", help="stateful invariant engine")
    f.add_argument("--target", choices=_target_choices(), default="vulnerable")
    f.add_argument("--strategy", choices=["random", "corpus"], default="random",
                   help="random = blind stateful fuzzer; corpus = coverage-guided "
                        "(AFL-style) fuzzer that keeps and mutates inputs that reach "
                        "new behaviour -- stronger on deep, ordered, state-gated bugs")
    f.add_argument("--runs", type=int, default=200)
    f.add_argument("--steps", type=int, default=12)
    f.add_argument("--seed", type=int, default=0)
    f.add_argument("--out")
    f.set_defaults(func=cmd_fuzz)

    fb = sub.add_parser("fuzz-bench",
                        help="coverage-guided vs random ablation on the hard/deep fixtures")
    fb.add_argument("--budget", type=int, default=4000)
    fb.add_argument("--steps", type=int, default=20)
    fb.add_argument("--seed", type=int, default=0)
    fb.add_argument("--out")
    fb.set_defaults(func=cmd_fuzz_bench)

    r = sub.add_parser("reproduce", help="reproduce a failing sequence")
    r.add_argument("--target", choices=_target_choices(), default="vulnerable")
    r.add_argument("--invariant", required=True)
    r.add_argument("--runs", type=int, default=200)
    r.add_argument("--steps", type=int, default=12)
    r.add_argument("--seed", type=int, default=0)
    r.set_defaults(func=cmd_reproduce)

    cr = sub.add_parser("cargo-repro",
                        help="run a pallet witness as a real cargo test")
    cr.add_argument("--witness", required=True,
                    help="a witness-*.json from `blackheart drive`")
    cr.set_defaults(func=cmd_cargo_repro)

    tg = sub.add_parser("targets", help="list executable invariant-engine targets")
    tg.add_argument("--out")
    tg.set_defaults(func=cmd_targets)

    cov = sub.add_parser(
        "coverage",
        help="attack-class model coverage: which objective categories the engine can break",
    )
    cov.add_argument("--out")
    cov.add_argument("--unified", action="store_true",
                     help="join model, capability and taxonomy coverage into one ledger")
    cov.add_argument("--ratchet", nargs="?", const="benchmarks/coverage-corpus.json",
                     default=None,
                     help="measure the semantic coverage ratchet over the fixed corpus")
    cov.add_argument("--min-rate", type=float, default=None,
                     help="ratchet target (default: the corpus manifest's min_rate)")
    cov.add_argument("--json", action="store_true",
                     help="render the ratchet as JSON")
    cov.set_defaults(func=cmd_coverage)

    cxm = sub.add_parser(
        "chain-matrix",
        help="each chain's own bug classes, and the compound with a value class",
    )
    cxm.add_argument("root", nargs="?", default=".",
                     help="source tree to scan (default: current directory)")
    cxm.add_argument("--json", action="store_true", help="render the report as JSON")
    cxm.set_defaults(func=cmd_chain_matrix)

    pqc = sub.add_parser(
        "pqc",
        help="post-quantum misuse models and the migration-code reviewer",
    )
    pqsub = pqc.add_subparsers(dest="pqc_command", required=True)
    pqsub.add_parser("models", help="list the executable PQ vulnerable/guarded pairs")
    pqscan = pqsub.add_parser(
        "scan", help="review migration code: hybrid, rotation, legacy claim, verifier")
    pqscan.add_argument("root", nargs="?", default=".",
                        help="source tree to scan (default: current directory)")
    pqscan.add_argument("--json", action="store_true", help="render the report as JSON")
    pqc.set_defaults(func=cmd_pqc)

    lor = sub.add_parser(
        "logic-review",
        help="oracle-free logic review: a model proposes falsifiable leads from source",
    )
    lor.add_argument("root", nargs="?", default=".",
                     help="source tree to review (default: current directory)")
    lor.add_argument("--no-model", action="store_true",
                     help="force UNAVAILABLE instead of using a configured provider")
    lor.add_argument("--max-files", type=int, default=20,
                     help="cap on files sent to the model (default: 20)")
    lor.add_argument("--public-source", action="store_true",
                     help="the source is public; allow it to reach a remote model "
                          "(default: the privacy gate keeps it on-host)")
    lor.add_argument("--json", action="store_true", help="render the report as JSON")
    lor.set_defaults(func=cmd_logic_review)

    les = sub.add_parser(
        "lessons",
        help="stay on top: learn new lessons, digest code, formulate and exercise a plan",
    )
    lessub = les.add_subparsers(dest="lessons_command", required=True)

    les_sync = lessub.add_parser(
        "sync", help="ingest public lesson sources and map each lesson to a model")
    les_sync.add_argument("--feed", action="append", default=[],
                          help="one more https lesson URL (repeatable)")
    les_sync.add_argument("--feeds-file", default="",
                          help="a JSON list of feeds (default: ~/.blackheart/feeds.json)")
    les_sync.add_argument("--offline", action="store_true",
                          help="read the cache only; a cache miss is SOURCE_UNAVAILABLE")
    les_sync.add_argument("--limit", type=int, default=None,
                          help="cap on entries read from a listing feed")
    les_sync.add_argument("--json", action="store_true", help="render the report as JSON")

    les_daily = lessub.add_parser(
        "daily", help="the daily loop: learn from the feeds, then name what to build next")
    les_daily.add_argument("--feed", action="append", default=[],
                           help="one more https lesson URL (repeatable)")
    les_daily.add_argument("--feeds-file", default="",
                           help="a JSON list of feeds (default: ~/.blackheart/feeds.json)")
    les_daily.add_argument("--offline", action="store_true",
                           help="read the cache only; a cache miss is SOURCE_UNAVAILABLE")
    les_daily.add_argument("--limit", type=int, default=None,
                           help="cap on entries read from a listing feed")
    les_daily.add_argument("--json", action="store_true", help="render the report as JSON")

    les_inc = lessub.add_parser(
        "incidents",
        help="dispose of every technique a live incident feed names: modelled, "
             "vocabulary gap, or declared out of scope")
    les_inc.add_argument("--url", default="",
                         help="the incident JSON feed (default: DeFiLlama /hacks)")
    les_inc.add_argument("--offline", action="store_true",
                         help="read the cache only; a cache miss is SOURCE_UNAVAILABLE")
    les_inc.add_argument("--json", action="store_true", help="render the ledger as JSON")

    les_digest = lessub.add_parser(
        "digest", help="inventory a tree: languages, sinks, gates, chain primitives")
    les_digest.add_argument("root", nargs="?", default=".",
                            help="source tree to digest (default: current directory)")
    les_digest.add_argument("--json", action="store_true", help="render the digest as JSON")

    les_plan = lessub.add_parser(
        "plan", help="ranked conjectures, each naming the model that can falsify it")
    les_plan.add_argument("root", nargs="?", default=".",
                          help="source tree to plan against (default: current directory)")
    les_plan.add_argument("--execute", action="store_true",
                          help="run each named model pair in the authorised self-test context")
    les_plan.add_argument("--max-files", type=int, default=0,
                          help="code files to match (default: the engine's own bound)")
    les_plan.add_argument("--runs", type=int, default=10)
    les_plan.add_argument("--steps", type=int, default=8)
    les_plan.add_argument("--max", type=int, default=60,
                          help="cap on conjectures shown (default: 60)")
    les_plan.add_argument("--no-composed", dest="with_composed", action="store_false",
                          help="do not add the composed tactics to the matcher")
    les_plan.add_argument("--json", action="store_true", help="render the plan as JSON")

    les_reach = lessub.add_parser(
        "reach", help="is a conjecture's sink reachable, gated, unreachable or unsupported?")
    les_reach.add_argument("root", nargs="?", default=".",
                           help="source tree to plan and reach (default: current directory)")
    les_reach.add_argument("--max-files", type=int, default=0,
                           help="code files to match (default: the engine's own bound)")
    les_reach.add_argument("--max", type=int, default=60,
                           help="cap on conjectures considered (default: 60)")
    les_reach.add_argument("--status", action="append", default=[],
                           choices=["REACHABLE", "GATED", "UNREACHABLE", "UNSUPPORTED"],
                           help="keep only this status (repeatable)")
    les_reach.add_argument("--no-composed", dest="with_composed", action="store_false",
                           help="do not add the composed tactics to the matcher")
    les_reach.add_argument("--json", action="store_true", help="render the report as JSON")

    les_cert = lessub.add_parser(
        "certify", help="certify each compound objective's model pair to a depth")
    les_cert.add_argument("root", nargs="?", default=".",
                          help="source tree to plan and certify (default: current directory)")
    les_cert.add_argument("--depth", type=int, default=3,
                          help="max sequence length enumerated (default: 3)")
    les_cert.add_argument("--all", dest="all_origins", action="store_true",
                          help="certify every modelled conjecture, not only compounds")
    les_cert.add_argument("--max", type=int, default=60,
                          help="cap on conjectures considered (default: 60)")
    les_cert.add_argument("--json", action="store_true", help="render the report as JSON")

    les_scaffold = lessub.add_parser(
        "scaffold", help="write the failing-first test for one backlog entry")
    les_scaffold.add_argument("tactic", help="tactic id (see `blackheart lessons backlog`)")
    les_scaffold.add_argument("--out", required=True,
                              help="directory the test is written to")
    les_scaffold.add_argument("--force", action="store_true",
                              help="rewrite an existing scaffold")
    les_scaffold.add_argument("--json", action="store_true", help="render the result as JSON")

    les_back = lessub.add_parser(
        "backlog", help="learned mechanisms with no model, as implementation tasks")
    les_back.add_argument("--write", default="", help="write the task list to a path")
    les_back.add_argument("--scaffolded", default="",
                          help="directory of scaffolds; skip tactics that already have one")
    les_back.add_argument("--json", action="store_true", help="render the tasks as JSON")
    for les_sub in (les_sync, les_daily, les_digest, les_plan, les_back, les_reach,
                    les_cert, les_scaffold):
        les_sub.add_argument("--corpus", default="",
                             help="the tactic corpus file (default: ~/.blackheart/tactics.json)")
        les_sub.add_argument("--cache", default="",
                             help="the feed cache directory (default: beside the corpus)")
    les.set_defaults(func=cmd_lessons)

    rel = sub.add_parser(
        "relations",
        help="generate a target's own state relations and falsify them",
    )
    relsub = rel.add_subparsers(dest="relations_cmd")

    rel_disc = relsub.add_parser(
        "discover", help="derive the relations of one target and search for a break")
    rel_disc.add_argument("--target", default="",
                          help="registered target name (see `blackheart differential --list`)")
    rel_disc.add_argument("--source", default="",
                          help="a local source tree or file to derive the model from")
    rel_disc.add_argument("--contract", default="",
                          help="with --source: one root contract (default: compose the tree)")
    rel_disc.add_argument("--pair", default="",
                          help="a differential pair by kind or member name: only a "
                               "relation the vulnerable twin breaks and the control holds "
                               "is VALIDATED")
    rel_disc.add_argument("--depth", type=int, default=3,
                          help="max sequence length searched (default: 3)")
    rel_disc.add_argument("--budget", type=int, default=20000,
                          help="state budget for the search (default: 20000)")
    rel_disc.add_argument("--cap", type=int, default=24,
                          help="cap on generated relations (default: 24)")
    rel_disc.add_argument("--json", action="store_true", help="render the report as JSON")

    rel_peers = relsub.add_parser(
        "peers", help="compare every implementation of one interface against the majority")
    rel_peers.add_argument("--kind", required=True,
                           help="target kind, e.g. erc4626 (see `blackheart differential --list`)")
    rel_peers.add_argument("--depth", type=int, default=2,
                           help="max sequence length searched (default: 2)")
    rel_peers.add_argument("--budget", type=int, default=3000,
                           help="state budget per member (default: 3000)")
    rel_peers.add_argument("--json", action="store_true", help="render the report as JSON")

    rel_pairs = relsub.add_parser(
        "pairs", help="sweep every differential pair and count validated relations")
    rel_pairs.add_argument("--depth", type=int, default=2,
                           help="max sequence length searched (default: 2)")
    rel_pairs.add_argument("--budget", type=int, default=4000,
                           help="state budget per target (default: 4000)")
    rel_pairs.add_argument("--limit", type=int, default=0,
                           help="only the first N pairs (default: all)")
    rel_pairs.add_argument("--json", action="store_true", help="render the sweep as JSON")
    rel.set_defaults(func=cmd_relations)

    unnamed = sub.add_parser(
        "unnamed",
        help="what is wrong here that nobody has named yet: derive the relation, "
             "resolve the oracle, classify the verdict",
    )
    unnamed.add_argument("--source", default="",
                         help="a local source tree or file to derive the model from")
    unnamed.add_argument("--contract", default="",
                         help="with --source: one root contract")
    unnamed.add_argument("--target", default="",
                         help="a registered model name")
    unnamed.add_argument("--pair", default="",
                         help="a differential pair: the vulnerable member is the "
                              "target and the control is the oracle")
    unnamed.add_argument("--control-source", default="",
                         help="a guarded twin to use as the oracle")
    unnamed.add_argument("--execute", action="store_true",
                         help="replay each broken relation on the real source and the "
                              "guarded twin; BOUND only when the twin rejects the same "
                              "sequence (needs --source)")
    unnamed.add_argument("--depth", type=int, default=3,
                         help="max sequence length searched (default: 3)")
    unnamed.add_argument("--budget", type=int, default=20000,
                         help="state budget (default: 20000)")
    unnamed.add_argument("--peers", type=int, default=3,
                         help="max references to provision (default: 3)")
    unnamed.add_argument("--max-relations", type=int, default=24, dest="max_relations",
                         help="how many derived relations to search (default: 24; "
                              "the rest are reported as not searched, never as clean)")
    unnamed.add_argument("--no-provision", dest="provision", action="store_false",
                         help="do not derive or match a reference")
    unnamed.add_argument("--record", default="",
                         help="write UNNAMED/UNVERIFIED relations as UNCONFIRMED finding "
                              "leads into this findings directory")
    unnamed.add_argument("--promote", default="",
                         help="write each UNNAMED relation as a class record + a "
                              "failing-first test scaffold into this directory (a plan; "
                              "a model is registered by a human, never generated)")
    unnamed.add_argument("--fail-on-gap", dest="fail_on_gap", action="store_true",
                         help="exit 2 when the model is incomplete, the search truncated, "
                              "or a broken relation has no oracle")
    unnamed.add_argument("--json", action="store_true", help="render the report as JSON")
    unnamed.set_defaults(func=cmd_unnamed)

    formulate = sub.add_parser(
        "formulate",
        help="derive how a codebase can be exploited (money, authority, state, "
             "ordering, information, availability, delegation, input)",
    )
    formulate.add_argument("--source", required=True, help="a source tree")
    formulate.add_argument("--contract", default="",
                           help="compose one contract's link closure only")
    formulate.add_argument("--depth", type=int, default=3,
                           help="sequence bound (default: 3)")
    formulate.add_argument("--budget", type=int, default=200000,
                           help="sequence budget (default: 200000)")
    formulate.add_argument("--flash-depth", type=int, default=4,
                           help="capital-bundle bound (default: 4)")
    formulate.add_argument("--widen", type=int, default=1,
                           help="re-run a truncated, witness-free search at a "
                                "higher bound this many times before concluding "
                                "(default: 1; 0 disables)")
    formulate.add_argument("--compatibility", default="",
                           help="a compatibility record to authorise the "
                                "metamorphic falsifier (the other engines read "
                                "the model and do not require it)")
    formulate.add_argument("--json", action="store_true", help="render as JSON")
    formulate.set_defaults(func=cmd_formulate)

    poison_parser = sub.add_parser(
        "poison",
        help="generate a diverse portfolio of attack artifacts for one target "
             "(property harnesses, manipulation probes, priced scenarios, model "
             "witnesses and derived controls -- every attack type an engine can "
             "produce, labelled honestly, nothing fabricated)")
    poison_parser.add_argument("source", help="a source tree (or one .sol file)")
    poison_parser.add_argument("--contract", default="",
                               help="restrict to one contract")
    poison_parser.add_argument("--out", default="",
                               help="write the runnable artifacts to this directory")
    poison_parser.add_argument("--depth", type=int, default=3,
                               help="sequence bound for the model witness tier "
                                    "(default: 3)")
    poison_parser.add_argument("--budget", type=int, default=200000,
                               help="sequence budget (default: 200000)")
    poison_parser.add_argument("--failures", type=int, default=1,
                               help="witnesses per invariant (default: 1)")
    poison_parser.add_argument("--execute", action="store_true",
                               help="run the portfolio end-to-end through the "
                                    "engine for the tree's language: the Solidity "
                                    "source pipeline runs forge on the local tree, "
                                    "Node for JS/TS, python3/ruby/php/java/csharp "
                                    "for the ledger languages, cargo for a Rust "
                                    "pallet")
    poison_parser.add_argument("--control-source", default="",
                               help="the guarded twin that must reject the same "
                                    "sequence; without it a run is "
                                    "REPRODUCED_UNCONTROLLED, never a confirmation")
    poison_parser.add_argument("--compatibility", default="",
                               help="optional: a compatibility record for an engine "
                                    "stage that requires one (a local source tree "
                                    "runs under its own source identity)")
    poison_parser.add_argument("--repository", default="",
                               help="the repository the record is bound to")
    poison_parser.add_argument("--commit", default="",
                               help="the commit the record is bound to")
    poison_parser.add_argument("--json", action="store_true", help="render as JSON")
    poison_parser.set_defaults(func=cmd_poison)

    assumption = sub.add_parser(
        "assumption",
        help="falsify the environmental assumptions a protocol relies on: poison "
             "its token counterparty (fee/rebasing/silent-transfer) and re-certify, "
             "VALIDATED only when a control twin survives the same poison")
    asub2 = assumption.add_subparsers(dest="assumption_cmd")
    assum_list = asub2.add_parser(
        "list", help="list the poisonable assumptions (the counterparty variants)")
    assum_list.add_argument("--json", action="store_true", help="render as JSON")
    assum_screen = asub2.add_parser(
        "screen", help="poison a target's token and judge the break against a control")
    assum_screen.add_argument("--target", default="",
                              help="a registered target name (see `blackheart differential --list`)")
    assum_screen.add_argument("--source", default="",
                              help="a local .sol tree or file to compose")
    assum_screen.add_argument("--contract", default="",
                              help="with --source: one root contract")
    assum_screen.add_argument("--control", default="",
                              help="a registered control (guarded twin) target name")
    assum_screen.add_argument("--control-source", default="",
                              help="a guarded twin tree or file")
    assum_screen.add_argument("--control-contract", default="",
                              help="with --control-source: one root contract")
    assum_screen.add_argument("--poison", default="fee-on-transfer",
                              help="a variant id (see `blackheart assumption list`)")
    assum_screen.add_argument("--depth", type=int, default=3,
                              help="max sequence length enumerated (default: 3)")
    assum_screen.add_argument("--budget", type=int, default=60000,
                              help="sequence budget (default: 60000)")
    assum_screen.add_argument("--relations", dest="relations", action="store_true",
                              default=True,
                              help="also diff the target's derived relations (default on)")
    assum_screen.add_argument("--no-relations", dest="relations", action="store_false",
                              help="skip the relation pass (faster)")
    assum_screen.add_argument("--json", action="store_true", help="render as JSON")
    assumption.set_defaults(func=cmd_assumption)

    vf = sub.add_parser(
        "vfmath",
        help="falsify the arithmetic of a contract's value map (monotone, positive, "
             "homogeneous, subadditive) by sampling f(input) and judging a break "
             "against a control twin")
    vf.add_argument("--target", default="", help="a registered target name")
    vf.add_argument("--source", default="", help="a local .sol tree or file to compose")
    vf.add_argument("--contract", default="", help="with --source: one root contract")
    vf.add_argument("--control", default="", help="a registered control target name")
    vf.add_argument("--control-source", default="", help="a guarded twin tree or file")
    vf.add_argument("--control-contract", default="",
                    help="with --control-source: one root contract")
    vf.add_argument("--op", required=True, help="the operation to sample (e.g. deposit)")
    vf.add_argument("--param", required=True, help="its input parameter (e.g. amount)")
    vf.add_argument("--output", required=True,
                    help="dotted snapshot path to the result (e.g. shares.attacker)")
    vf.add_argument("--actor", default="attacker", help="the acting account")
    vf.add_argument("--grid", default="",
                    help="comma-separated input grid (default: the built-in grid)")
    vf.add_argument("--json", action="store_true", help="render as JSON")
    vf.set_defaults(func=cmd_vfmath)

    aede = sub.add_parser(
        "aede",
        help="run the automatic research loop: intake -> original hypotheses -> "
             "experiments -> refinement")
    aede.add_argument("--source", default="", help="a source tree or file")
    aede.add_argument("--bench", action="store_true",
                      help="run the cross-language benchmark with negative controls")
    aede.add_argument("--install-tools", action="store_true",
                      help="install the stack's missing tools through the pinned "
                           "installers (explicit consent; off by default)")
    aede.add_argument("--contract", default="", help="a contract to root the model on")
    aede.add_argument("--depth", type=int, default=3)
    aede.add_argument("--budget", type=int, default=200000)
    aede.add_argument("--no-refine", action="store_true",
                      help="skip the depth+1 escalation of a stopped target")
    aede.add_argument("--json", action="store_true", help="render as JSON")
    aede.set_defaults(func=cmd_aede)

    flash = sub.add_parser(
        "flash",
        help="search the actor's own atomic bundles with unlimited temporary "
             "capital, repaid before profit is counted",
    )
    flash.add_argument("--target", default="", help="a registered model name")
    flash.add_argument("--source", default="",
                       help="a local source tree (one model per tree)")
    flash.add_argument("--contract", default="", help="with --source: one root")
    flash.add_argument("--actor", default="", help="the unprivileged actor")
    flash.add_argument("--depth", type=int, default=4,
                       help="bundle length bound (default: 4)")
    flash.add_argument("--fee-bps", type=int, default=0,
                       help="flash fee in basis points (default: 0)")
    flash.add_argument("--budget", type=int, default=200000,
                       help="bundle budget (default: 200000)")
    flash.add_argument("--json", action="store_true", help="render as JSON")
    flash.set_defaults(func=cmd_flash)

    inc = sub.add_parser(
        "incidents",
        help="historical exploit catalogue: what was exploited and the model that replays it",
    )
    isub = inc.add_subparsers(dest="incidents_cmd")
    isub.add_parser("list", help="group every entry by objective category")
    ish = isub.add_parser("show", help="one entry, its replay command and its limit")
    ish.add_argument("id", help="incident id (see `blackheart incidents list`)")
    isub.add_parser("coverage", help="which objective categories carry an entry")
    inc.set_defaults(func=cmd_incidents)

    rev = sub.add_parser(
        "reverse",
        help="reverse-engineer a closed component from its runtime bytecode",
    )
    rev.add_argument("--code", default="", help="runtime bytecode as hex, or @FILE")
    rev.add_argument("--address", default="", help="deployed address (read-only eth_getCode)")
    rev.add_argument("--chain", default="mainnet", help="chain name or id for --address")
    rev.add_argument("--rpc", default=None, help="RPC endpoint for --address")
    rev.add_argument("--cfg", action="store_true", help="include the control-flow graph")
    rev.add_argument("--json", action="store_true", help="render the report as JSON")
    rev.set_defaults(func=cmd_reverse)

    mkt = sub.add_parser(
        "market",
        help="price a market-manipulation scenario: fund, manipulate, extract",
    )
    msub = mkt.add_subparsers(dest="market_cmd", required=True)
    msim = msub.add_parser("simulate", help="run a declarative scenario and price the attacker")
    msim.add_argument("--scenario", required=True, help="scenario JSON file")
    msim.add_argument("--json", action="store_true", help="render the result as JSON")
    mkt.set_defaults(func=cmd_market)

    val = sub.add_parser(
        "value",
        help="universal value & profitability engine: classify fields, price violations",
    )
    vsub = val.add_subparsers(dest="sub", required=True)
    vc = vsub.add_parser("classify", help="how a target's snapshot fields are read as value")
    vc.add_argument("--target", choices=_target_choices(), default="vulnerable")
    vc.add_argument("--out")
    vc.set_defaults(func=cmd_value)
    vt = vsub.add_parser("targets", help="which targets expose trackable attacker value")
    vt.add_argument("--out")
    vt.set_defaults(func=cmd_value)
    va = vsub.add_parser("analyse", help="price a target's discovered violations")
    va.add_argument("--target", choices=_target_choices(), default="vulnerable")
    va.add_argument("--seed", type=int, default=0)
    va.add_argument("--steps", type=int, default=6)
    va.add_argument("--budget", type=int, default=4000)
    va.add_argument("--out")
    va.set_defaults(func=cmd_value)

    asr = sub.add_parser(
        "assure",
        help="bounded-exhaustive certification + the search portfolio (can't-miss discipline)",
    )
    asub = asr.add_subparsers(dest="sub", required=True)
    ao = asub.add_parser(
        "oracles",
        help="audit the declared invariants: can each one catch anything at all?",
    )
    ao.add_argument("--target", choices=_target_choices(), default="vulnerable")
    ao.add_argument("--depth", type=int, default=3, help="state-sampling depth")
    ao.add_argument("--max-sequences", type=int, default=4000)
    ao.add_argument("--out")
    ao.set_defaults(func=cmd_assure)
    ac = asub.add_parser(
        "certify",
        help="exhaustively enumerate every sequence up to a depth; prove absence within the bound",
    )
    ac.add_argument("--target", choices=_target_choices(), default="vulnerable")
    ac.add_argument("--depth", type=int, default=3, help="max sequence length enumerated")
    ac.add_argument("--max-sequences", type=int, default=200000)
    ac.add_argument("--no-price", action="store_true", help="skip value pricing of hits")
    ac.add_argument("--incremental", default="",
                    help="reuse a certificate whose target/budget fingerprint matches "
                         "(a directory; a miss re-runs the search)")
    ac.add_argument("--out")
    ac.set_defaults(func=cmd_assure)
    ad = asub.add_parser(
        "directed",
        help="directed beam search: value-moving paths first, with a recorded bound",
    )
    ad.add_argument("--target", choices=_target_choices(), default="vulnerable")
    ad.add_argument("--depth", type=int, default=4)
    ad.add_argument("--max-states", dest="max_sequences", type=int, default=200000)
    ad.add_argument("--beam", type=int, default=500)
    ad.add_argument("--param-sets", type=int, default=32)
    ad.add_argument("--out")
    ad.set_defaults(func=cmd_assure)
    ai = asub.add_parser(
        "induct",
        help="prove an invariant by induction over the reachable state set",
    )
    ai.add_argument("--target", choices=_target_choices(), default="vulnerable")
    ai.add_argument("--inv", default="",
                    help="the invariant id (default: every declared one)")
    ai.add_argument("--depth", type=int, default=3)
    ai.add_argument("--max-states", type=int, default=20000)
    ai.add_argument("--json", action="store_true")
    ai.set_defaults(func=cmd_assure, assure_action="induct")
    ainf = asub.add_parser(
        "infer",
        help="infer the invariants a target obeys (Houdini over the reachable set)",
    )
    ainf.add_argument("--target", choices=_target_choices(), default="vulnerable")
    ainf.add_argument("--depth", type=int, default=3)
    ainf.add_argument("--max-states", type=int, default=20000)
    ainf.add_argument("--prove", action="store_true",
                      help="feed every survivor to induction and report the "
                           "proved subset (a survivor is consistent, not proved)")
    ainf.add_argument("--json", action="store_true")
    ainf.set_defaults(func=cmd_assure, assure_action="infer")
    ab = asub.add_parser(
        "bmc",
        help="solve a deep witness from a JSON spec (SMT escalation past the depth bound)",
    )
    ab.add_argument("--spec",
                    help="a JSON spec (initial, domains, ops, invariant)")
    ab.add_argument("--source",
                    help="a Solidity tree; derive the model and its conservation invariants")
    ab.add_argument("--contract", help="the contract to model under --source")
    ab.add_argument("--depth", type=int, default=12)
    ab.add_argument("--max-paths", type=int, default=200000)
    ab.add_argument("--json", action="store_true")
    ab.set_defaults(func=cmd_assure, assure_action="bmc")
    al = asub.add_parser(
        "live",
        help="find a reachable state from which a goal operation can never be called",
    )
    al.add_argument("--target", choices=_target_choices(), default="vulnerable")
    al.add_argument("--goal", required=True, help="e.g. withdraw, redeem, claim")
    al.add_argument("--depth", type=int, default=3)
    al.add_argument("--max-states", type=int, default=20000)
    al.add_argument("--json", action="store_true")
    al.set_defaults(func=cmd_assure, assure_action="live")
    ar = asub.add_parser(
        "refine",
        help="do the old model's invariants still hold on the new model?",
    )
    ar.add_argument("--old", required=True, choices=_target_choices())
    ar.add_argument("--new", required=True, choices=_target_choices())
    ar.add_argument("--depth", type=int, default=3)
    ar.add_argument("--max-states", type=int, default=20000)
    ar.add_argument("--json", action="store_true")
    ar.set_defaults(func=cmd_assure, assure_action="refine")
    ap = asub.add_parser(
        "portfolio",
        help="run every strategy, union the counterexamples, report which covered what",
    )
    ap.add_argument("--target", choices=_target_choices(), default="vulnerable")
    ap.add_argument("--depth", type=int, default=3, help="exhaustive-certificate depth")
    ap.add_argument("--max-sequences", type=int, default=100000)
    ap.add_argument("--runs", type=int, default=4000, help="coverage-guided corpus budget")
    ap.add_argument("--random-runs", type=int, default=400)
    ap.add_argument("--strategies", default="",
                    help="comma-separated subset (default: all) of "
                         "oracles,exhaustive,adaptive,guided,corpus,random")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--workers", type=int, default=1,
                    help="run strategies concurrently (isolated-state targets only)")
    ap.add_argument("--out")
    ap.set_defaults(func=cmd_assure)

    sem = sub.add_parser(
        "semantic",
        help="semantic recall over findings and records (stdlib BM25)",
    )
    semsub = sem.add_subparsers(dest="sub", required=True)
    si = semsub.add_parser("index", help="index findings/records from JSON or JSONL")
    si.add_argument("--input", required=True, help="JSON list/object or JSONL")
    si.add_argument("--out", default="", help="index file (JSONL); omit for in-memory")
    si.add_argument("--kind", default="finding", help="record kind label")
    si.set_defaults(func=cmd_semantic)
    ss = semsub.add_parser("search", help="rank indexed documents for a query")
    ss.add_argument("--index", required=True, help="index file written by 'semantic index'")
    ss.add_argument("--query", required=True)
    ss.add_argument("--k", type=int, default=5)
    ss.add_argument("--json", action="store_true")
    ss.set_defaults(func=cmd_semantic)

    pln = sub.add_parser(
        "plan",
        help="grounded next-step plan; deterministic unless --provider is given",
    )
    pln.add_argument("--target", default="(unspecified)")
    pln.add_argument("--context", default="",
                     help="JSON context: target, candidates, facts, memory")
    pln.add_argument("--provider", action="store_true",
                     help="ask a configured model (the deterministic plan is the default)")
    pln.add_argument("--known-engines", default="",
                     help="comma-separated engines a step may name")
    pln.add_argument("--known-objectives", default="",
                     help="comma-separated objectives a step may name")
    pln.add_argument("--max-steps", type=int, default=3)
    pln.add_argument("--budget-tokens", type=int, default=None)
    pln.add_argument("--budget-turns", type=int, default=None)
    pln.add_argument("--json", action="store_true")
    pln.set_defaults(func=cmd_plan)

    hn = sub.add_parser(
        "hunt",
        help="the universal hunt: every engine in order (recall -> search -> certify "
             "-> verify -> order -> remember) with one honest verdict",
    )
    hn.add_argument("--target", choices=_target_choices(), default="vulnerable")
    hn.add_argument("--source", default="",
                    help="run the hunt on a source tree's own derived model "
                         "(Rust: an Anchor account model or a Substrate pallet)")
    hn.add_argument("--control-source", default="",
                    help="with --source, a guarded twin tree that establishes the "
                         "discriminating control for verification")
    hn.add_argument("--contract", default="",
                    help="with --source on a Solidity tree, compose this contract "
                         "(default: every contract in the tree)")
    hn.add_argument("--control-contract", default="",
                    help="with --control-source, the twin's contract name when it "
                         "differs from --contract (a renamed guarded twin)")
    hn.add_argument("--no-auto-control", action="store_true",
                    help="do not infer a guarded twin from the target's own tree "
                         "(the control is then UNKNOWN, never assumed-pass)")
    hn.add_argument("--repro", action="store_true",
                    help="with --source on a JavaScript/TypeScript tree, replay the "
                         "found witness on the real source through Node")
    hn.add_argument("--unnamed", action="store_true",
                    help="with --source, add relation leads (a property the "
                         "target's own state algebra breaks that no declared "
                         "invariant covers); a lead, never a finding")
    hn.add_argument("--unnamed-execute", dest="unnamed_execute",
                    action="store_true",
                    help="with --source --unnamed, replay each broken relation "
                         "on the real source and the --control-source twin; "
                         "BOUND only when the twin rejects the same sequence")
    hn.add_argument("--stages", default="",
                    help="comma-separated subset of "
                         "recall,search,certify,verify,order,remember (default: all)")
    hn.add_argument("--depth", type=int, default=3, help="exhaustive-certificate depth")
    hn.add_argument("--max-sequences", type=int, default=100000)
    hn.add_argument("--runs", type=int, default=4000, help="coverage-guided corpus budget")
    hn.add_argument("--random-runs", type=int, default=400)
    hn.add_argument("--strategies", default="",
                    help="comma-separated search subset (default: all)")
    hn.add_argument("--profile", choices=("", "opportunist", "organized", "state-grade"),
                    default="",
                    help="condition the whole search with an adversary profile")
    hn.add_argument("--actor", default="",
                    help="the adversary's name (default: detect attacker, else the sole actor)")
    hn.add_argument("--concolic-rounds", type=int, default=3,
                    help="in-domain mutation rounds to turn a near-miss into a proof")
    hn.add_argument("--scenario", default="",
                    help="ordering scenario to search (see 'statespace mempool list')")
    hn.add_argument("--max-attacker-steps", type=int, default=3)
    hn.add_argument("--max-orderings", type=int, default=4000)
    hn.add_argument("--memory", action="store_true",
                    help="enable cross-target recall + write-back (opt-in)")
    hn.add_argument("--memory-path", default="research/private/attack-memory.jsonl")
    hn.add_argument("--control", default="",
                    help="the guarded twin target that establishes the discriminating "
                         "control for verification (e.g. safe)")
    hn.add_argument("--in-scope", action="store_true",
                    help="the target asset is within an authorized program scope")
    hn.add_argument("--scope-reference", default="")
    hn.add_argument("--authorized", action="store_true",
                    help="active testing was authorized by the scope gate")
    hn.add_argument("--seed", type=int, default=0)
    hn.add_argument("--json", action="store_true")
    hn.add_argument("--out")
    hn.add_argument("--compatibility", metavar="RECORD",
                    help="language-aware compatibility record (JSON) for this target; "
                         "required unless an enclosing run already authorised it")
    hn.set_defaults(func=cmd_hunt)

    lrp = sub.add_parser(
        "lang-repro",
        help="execute a declarative reproduction in a breadth language's own "
             "runtime (python/ruby/php/java/csharp)")
    lrp.add_argument("--spec",
                     help="JSON spec: language, source, class_name, steps")
    lrp.add_argument("--spec-dir",
                     help="run every *.json spec in a directory and summarise")
    lrp.add_argument("--cmd",
                     help="run an operator-supplied harness command and parse "
                          "REPRODUCED/FAIL from its stdout (any language)")
    lrp.add_argument("--timeout", type=int, default=60,
                     help="seconds before --cmd is stopped (default 60)")
    lrp.add_argument("--json", action="store_true")
    lrp.set_defaults(func=cmd_lang_repro)

    crew_parser = sub.add_parser(
        "crew",
        help="one supervisor, many bounded units: plan the DAG or run it",
    )
    crew_sub = crew_parser.add_subparsers(dest="crew_cmd", required=True)
    for crew_name, crew_help in (
        ("plan", "print the deterministic unit DAG"),
        ("run", "run the crew and report one verdict"),
    ):
        cp = crew_sub.add_parser(crew_name, help=crew_help)
        source_group = cp.add_mutually_exclusive_group(required=True)
        source_group.add_argument("--target", choices=_target_choices(),
                                  help="invariant-engine registry target")
        source_group.add_argument("--source",
                                  help="local source tree to intake, model and search")
        cp.add_argument("--mission", default="")
        cp.add_argument("--strategies", default="exhaustive,corpus,random",
                        help="comma-separated search strategies (one unit each)")
        cp.add_argument("--depth", type=int, default=3)
        cp.add_argument("--max-sequences", type=int, default=100000)
        cp.add_argument("--corpus-sequences", type=int, default=4000)
        cp.add_argument("--random-runs", type=int, default=400)
        cp.add_argument("--profile", choices=("", "opportunist", "organized",
                                              "state-grade"), default="")
        cp.add_argument("--actor", default="")
        cp.add_argument("--control", default="",
                        help="guarded-twin registry target")
        cp.add_argument("--workers", type=int, default=4,
                        help="units that may run at the same time")
        cp.add_argument("--budget-turns", type=int, default=None,
                        help="maximum units the whole crew may start")
        scope_group = cp.add_mutually_exclusive_group()
        scope_group.add_argument("--in-scope", action="store_true")
        scope_group.add_argument("--out-of-scope", action="store_true")
        auth_group = cp.add_mutually_exclusive_group()
        auth_group.add_argument("--authorized", action="store_true")
        auth_group.add_argument("--not-authorized", action="store_true")
        cp.add_argument("--scope-reference", default="")
        cp.add_argument("--compatibility", metavar="RECORD",
                        help="compatibility record (JSON or path) for this target")
        cp.add_argument("--audit", default="",
                        help="append every unit outcome to a hash-chained log")
        cp.add_argument("--engine", choices=("", "evmworld"), default="",
                        help="verifier engine: 'evmworld' runs a bytecode repro spec on "
                             "blackheart's own EVM (a distinct engine from the model)")
        cp.add_argument("--repro-spec", metavar="FILE", default="",
                        help="bytecode reproduction spec (JSON) for --engine evmworld")
        cp.add_argument("--json", action="store_true")
        cp.set_defaults(func=cmd_crew)

    df = sub.add_parser(
        "differential",
        help="run every vulnerable/guarded target pair and assert the expected contrast",
    )
    df.add_argument("--runs", type=int, default=400)
    df.add_argument("--steps", type=int, default=10)
    df.add_argument("--seed", type=int, default=0)
    df.add_argument(
        "--depth", type=int, default=6,
        help="when random search finds nothing on a vulnerable twin, escalate to the "
             "bounded-exhaustive certifier at this depth (0 disables the escalation)",
    )
    df.add_argument("--out")
    df.add_argument(
        "--target",
        help="run only the pair whose vulnerable model has this registry name "
             "(the name `blackheart incidents show` prints)",
    )
    df.set_defaults(func=cmd_differential)

    from .adversary import PROFILES as _ADVERSARY_PROFILES

    adv = sub.add_parser(
        "adversary",
        help="adversary emulation: plan the campaign a given capability set would run",
    )
    advsub = adv.add_subparsers(dest="adversary_command", required=True)
    ap = advsub.add_parser("profiles", help="list the adversary profiles")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_adversary)
    apl = advsub.add_parser(
        "plan",
        help="lay out the staged campaign a profile would run for one objective",
    )
    apl.add_argument("--profile", required=True,
                     choices=sorted(_ADVERSARY_PROFILES))
    apl.add_argument("--objective", required=True,
                     help="one of the three mindset outcomes, verbatim")
    apl.add_argument("--asset", required=True)
    apl.add_argument("--target", default="", help="target component name (default: asset)")
    apl.add_argument("--authz", help="authorization record JSON; without it the plan "
                                     "is thinking only and no stage is executable")
    apl.add_argument("--json", action="store_true")
    apl.set_defaults(func=cmd_adversary)
    asrch = advsub.add_parser(
        "search",
        help="search a target within the budget a profile's capital and patience buy",
    )
    asrch.add_argument("--profile", required=True,
                       choices=sorted(_ADVERSARY_PROFILES))
    tgt = asrch.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--target", choices=_target_choices(),
                     help="a registry model to search")
    tgt.add_argument("--corpus", choices=_corpus_choices(),
                     help="a historical-corpus case (searches its vulnerable twin)")
    asrch.add_argument("--depth", type=int, default=None,
                       help="override the depth derived from the profile")
    asrch.add_argument("--actor", default="",
                       help="the actor the profile represents; default: detect it "
                            "('attacker' if the model has one, else its sole actor)")
    asrch.add_argument("--max-sequences", type=int, default=200000,
                       help="hard cap on sequences executed (a truncated bound is "
                            "reported, never read as clean)")
    asrch.add_argument("--no-price", action="store_true",
                       help="skip value pricing of witnesses")
    asrch.add_argument("--json", action="store_true")
    asrch.set_defaults(func=cmd_adversary_search)
    aprv = advsub.add_parser(
        "prove",
        help="state the negative as a theorem: no attack for this profile up to "
             "this bound, or a counterexample that refutes it",
    )
    aprv.add_argument("--target", required=True, choices=_target_choices())
    aprv.add_argument("--profile", required=True,
                      choices=sorted(_ADVERSARY_PROFILES))
    aprv.add_argument("--depth", type=int, default=None)
    aprv.add_argument("--actor", default="")
    aprv.add_argument("--max-sequences", type=int, default=200000)
    aprv.add_argument("--json", action="store_true")
    aprv.set_defaults(func=cmd_adversary_prove)

    cm = sub.add_parser("campaign", help="run the authorization-gated attack loop")
    cm.add_argument("--engagement", required=True)
    cm.add_argument("--profile", required=True)
    cm.add_argument("--authz", required=True)
    cm.add_argument("--asset", required=True)
    cm.add_argument("--workdir", default="research/private/engagements")
    cm.add_argument("--findings-dir", default="research/private/findings",
                    help="where campaign findings are automatically documented")
    cm.add_argument("--compatibility", metavar="RECORD",
                    help="language-aware compatibility record (JSON) for this target; "
                         "see `blackheart compat template` and "
                         "docs/SECURITY_TOOL_COMPATIBILITY.md")
    cm.set_defaults(func=cmd_campaign)

    v = sub.add_parser("verify", help="independent verification of a finding")
    v.add_argument("--finding", required=True)
    v.add_argument("--ctx", required=True)
    v.set_defaults(func=cmd_verify)

    tg = sub.add_parser(
        "triage",
        help="deterministic weak-finding gate: reject kill-signal classes before verification")
    tg.add_argument("--category", required=True,
                    help="finding class (e.g. idor, reflected-xss, open-redirect)")
    tg.add_argument("--evidence", action="append", default=[],
                    help="an established evidence tag (repeatable); see "
                         "blackheart.verify.triage.Evidence")
    tg.add_argument("--chain-demonstrated", action="store_true",
                    help="the required chain has been proven end to end")
    tg.add_argument("--json", action="store_true")
    tg.set_defaults(func=cmd_triage)

    rp = sub.add_parser("report", help="render a finding report")
    rp.add_argument("--finding", required=True)
    rp.add_argument("--out", required=True)
    rp.add_argument("--remediation")
    rp.add_argument("--draft", action="store_true",
                    help="write an internal draft even when the triage gate is unsatisfied")
    rp.set_defaults(func=cmd_report)

    eg = sub.add_parser("engagement", help="run the full reference engagement end-to-end")
    eg.add_argument("--workdir", default="research/private/reference-engagement")
    eg.add_argument("--findings-dir", default="research/private/findings",
                    help="where the engagement's finding is automatically documented")
    eg.set_defaults(func=cmd_engagement)

    ag = sub.add_parser("agents", help="list specialist agents and skills")
    ag.set_defaults(func=cmd_agents)

    ms = sub.add_parser("mindset", help="who BLACKHEART is + the question every mission answers")
    ms.add_argument("--json", action="store_true", help="emit the mindset as JSON")
    ms.add_argument("--question", action="store_true", help="print only the question")
    ms.add_argument("--persona", action="store_true", help="print only the persona")
    ms.add_argument("--lens-for", metavar="CATEGORY",
                    help="apply the lens to a vulnerability class")
    ms.add_argument("--text", action="append",
                    help="extra text to scan for attacker levers (repeatable)")
    ms.set_defaults(func=cmd_mindset)

    do = sub.add_parser("doctrine", help="the operational doctrine: identity, lifecycle, gates, invariants")
    do.add_argument("--json", action="store_true", help="emit the whole doctrine as JSON")
    do.add_argument("--prompt", action="store_true", help="emit the compact doctrine prompt block")
    do.add_argument("--phase", metavar="KEY", help="show one lifecycle phase (e.g. EXPLOIT_VALIDATION)")
    do.set_defaults(func=cmd_doctrine)

    cp = sub.add_parser(
        "compat",
        help="language-aware tool compatibility: registry, stack detection, gate")
    cp_sub = cp.add_subparsers(dest="compat_action", required=True)

    cp_reg = cp_sub.add_parser("registry", help="the verified per-language toolchain")
    cp_reg.add_argument("--language", help="narrow to one language (e.g. Rust, C++)")
    cp_reg.add_argument("--json", action="store_true")
    cp_reg.set_defaults(func=cmd_compat)

    cp_det = cp_sub.add_parser(
        "detect", help="identify the stack from source, manifests and build config")
    cp_det.add_argument("--root", default=".", help="repository root to scan")
    cp_det.add_argument("--json", action="store_true")
    cp_det.set_defaults(func=cmd_compat)

    cp_chk = cp_sub.add_parser(
        "check", help="the pre-execution compatibility gate (exit 2 on BLOCK)")
    cp_chk.add_argument("--file", required=True,
                        help="compatibility record JSON (templates/tool-compatibility.json)")
    cp_chk.add_argument("--smoke-test", choices=("passed", "failed", "not-run"),
                        help="record the smoke-test result before deciding")
    cp_chk.add_argument("--json", action="store_true")
    cp_chk.set_defaults(func=cmd_compat)

    cp_st = cp_sub.add_parser("statuses", help="the four permitted execution statuses")
    cp_st.add_argument("--json", action="store_true")
    cp_st.set_defaults(func=cmd_compat)

    cp_tpl = cp_sub.add_parser("template", help="print or write a blank record")
    cp_tpl.add_argument("--out", default="", help="write the record here")
    cp_tpl.set_defaults(func=cmd_compat)

    ev = sub.add_parser("evaluate",
                        help="controlled adversarial research-quality suite (local targets only)")
    ev.add_argument("--list", action="store_true", help="list the attack-class cases")
    ev.add_argument("--runs", type=int, default=400, help="fuzz runs per case")
    ev.add_argument("--steps", type=int, default=12, help="steps per fuzz run")
    ev.add_argument("--seed", type=int, default=0)
    ev.add_argument("--workdir", default="", help="write the JSON report here")
    ev.add_argument("--require-sampling", action="store_true",
                    help="exit 2 unless every attack class is independently sampled")
    ev.set_defaults(func=cmd_evaluate)

    eb = sub.add_parser(
        "evmbench",
        help="score an analyser report against EVMbench fix locations (key-free)")
    eb.add_argument("--dataset", required=True,
                    help="dataset root containing audits/ (openai/frontier-evals "
                         "project/evmbench)")
    eb.add_argument("--findings", nargs="+", required=True,
                    help="one or more engine JSON reports (Slither format)")
    eb.add_argument("--audit", action="append", default=[],
                    help="restrict to an audit id (repeatable; default: all)")
    eb.add_argument("--json", action="store_true", help="machine-readable report")
    eb.add_argument("--out", default="", help="write the JSON report here")
    eb.set_defaults(func=cmd_evmbench)

    it = sub.add_parser("intel", help="external intelligence via You.com (search, contents, research)")
    itsub = it.add_subparsers(dest="sub", required=True)

    ih = itsub.add_parser("health", help="probe You.com connectivity (unbilled)")
    ih.add_argument("--json", action="store_true")
    ih.add_argument("--timeout", type=int, default=30)
    ih.set_defaults(func=cmd_intel, allow_paid=False, max_paid_calls=0)

    isr = itsub.add_parser("search", help="web search (snippets by default)")
    isr.add_argument("query")
    isr.add_argument("--count", type=int, default=10)
    isr.add_argument("--freshness", default="", help="day|week|month|year|YYYY-MM-DDtoYYYY-MM-DD")
    isr.add_argument("--extract", default="", choices=["", "highlights", "full_page"],
                     help="paid page extraction (requires --allow-paid)")
    isr.add_argument("--allow-paid", action="store_true")
    isr.add_argument("--max-paid-calls", type=int, default=1)
    isr.add_argument("--timeout", type=int, default=30)
    isr.add_argument("--json", action="store_true")
    isr.set_defaults(func=cmd_intel)

    ic = itsub.add_parser("contents", help="fetch page content (paid)")
    ic.add_argument("--url", dest="urls", action="append", required=True)
    ic.add_argument("--allow-paid", action="store_true")
    ic.add_argument("--max-paid-calls", type=int, default=1)
    ic.add_argument("--timeout", type=int, default=30)
    ic.add_argument("--json", action="store_true")
    ic.set_defaults(func=cmd_intel)

    ir = itsub.add_parser("research", help="citation-backed research answer (paid)")
    ir.add_argument("question")
    ir.add_argument("--effort", default="standard",
                    choices=["lite", "standard", "deep", "exhaustive"])
    ir.add_argument("--allow-paid", action="store_true")
    ir.add_argument("--max-paid-calls", type=int, default=1)
    ir.add_argument("--timeout", type=int, default=180)
    ir.add_argument("--json", action="store_true")
    ir.set_defaults(func=cmd_intel)

    im = itsub.add_parser("mcp", help="emit the You.com MCP server config for an agent host")
    im.add_argument("--no-key", action="store_true", help="emit the keyless free profile")
    im.add_argument("--no-docs", action="store_true", help="omit the docs MCP server")
    im.set_defaults(func=cmd_intel)

    ip = itsub.add_parser("providers",
                          help="list intelligence providers and whether each is configured")
    ip.add_argument("--probe", action="store_true",
                    help="make a real, cheap request per configured provider")
    ip.add_argument("--timeout", type=int, default=20)
    ip.add_argument("--json", action="store_true")
    ip.set_defaults(func=cmd_intel)

    irt = itsub.add_parser(
        "route",
        help="search with You.com enforced (primary-only); keyless fallback is opt-in")
    irt.add_argument("query")
    irt.add_argument("--count", type=int, default=10)
    irt.add_argument("--order", default=",".join(DEFAULT_ORDER),
                     help="comma-separated provider preference order")
    irt.add_argument("--allow-fallback", action="store_true",
                     help="opt in to the keyless fallbacks when the primary fails "
                          "(default: primary-only, so a generic search never answers)")
    irt.add_argument("--cross-check", action="store_true",
                     help="also query the other configured providers and report disagreement")
    irt.add_argument("--timeout", type=int, default=20)
    irt.add_argument("--json", action="store_true")
    irt.set_defaults(func=cmd_intel)

    iset = itsub.add_parser("setup",
                            help="print exactly how to configure the intelligence layer")
    iset.add_argument("--json", action="store_true")
    iset.set_defaults(func=cmd_intel)

    ires = itsub.add_parser(
        "investigate",
        help="live research output, fenced as untrusted data with the attacker lens")
    ires.add_argument("query")
    ires.add_argument("--count", type=int, default=10)
    ires.add_argument("--order", default=",".join(DEFAULT_ORDER),
                      help="comma-separated provider preference order")
    ires.add_argument("--allow-fallback", action="store_true",
                      help="opt in to the keyless fallbacks when the primary fails")
    ires.add_argument("--cross-check", action="store_true",
                      help="also query the other configured providers and report disagreement")
    ires.add_argument("--timeout", type=int, default=20)
    ires.add_argument("--json", action="store_true")
    ires.set_defaults(func=cmd_intel)

    idis = itsub.add_parser(
        "discover",
        help="structured, verified discovery via You.com: RPC endpoints, contract "
             "addresses, chain ids (external text is a lead; a real call makes it a fact)")
    idis.add_argument("kind", choices=["rpc", "contract", "chain"])
    idis.add_argument("query", help="chain name, 'protocol chain', or chain name")
    idis.add_argument("--chain", default="", help="chain name, for contract lookups")
    idis.add_argument("--chain-id", type=int, default=None,
                      help="expected chain id; an endpoint that answers a different id is not verified")
    idis.add_argument("--rpc", default="",
                      help="RPC endpoint to verify a contract address against")
    idis.add_argument("--count", type=int, default=10)
    idis.add_argument("--no-probe", action="store_true",
                      help="do not call endpoints; return unverified candidates only")
    idis.add_argument("--timeout", type=int, default=15)
    idis.add_argument("--json", action="store_true")
    idis.set_defaults(func=cmd_intel)

    ib = itsub.add_parser(
        "bootstrap",
        help="write the intelligence config into a project's .openhands/ (for new projects)")
    ib.add_argument("--root", default=".", help="project root (default: current directory)")
    ib.add_argument("--force", action="store_true", help="overwrite an existing mcp.json")
    ib.add_argument("--json", action="store_true")
    ib.set_defaults(func=cmd_intel)

    se = sub.add_parser("search",
                        help="cached, de-duplicated web search (You.com first)")
    se.add_argument("query")
    se.add_argument("--count", type=int, default=10)
    se.add_argument("--order", default=",".join(DEFAULT_ORDER),
                    help="comma-separated provider preference order")
    se.add_argument("--allow-fallback", action="store_true",
                    help="opt in to the keyless fallbacks when the primary fails")
    se.add_argument("--cache", default="", help="cache directory (default: user cache)")
    se.add_argument("--no-cache", action="store_true", help="disable the query cache")
    se.add_argument("--ttl", type=int, default=86400, help="cache TTL in seconds")
    se.add_argument("--timeout", type=int, default=20)
    se.add_argument("--json", action="store_true")
    se.set_defaults(func=cmd_search)

    dd = sub.add_parser("dedupe",
                        help="search for an existing report of a finding (You.com)")
    dd.add_argument("--finding", required=True, help="finding id, e.g. FB-04")
    dd.add_argument("--dir", default="research/private/findings",
                    help="findings repository directory")
    dd.add_argument("--name", default="findings", help="repository log name")
    dd.add_argument("--count", type=int, default=8)
    dd.add_argument("--max-queries", type=int, default=3)
    dd.add_argument("--order", default=",".join(DEFAULT_ORDER),
                    help="comma-separated provider preference order")
    dd.add_argument("--no-fallback", dest="allow_fallback", action="store_false",
                    help="do not fall back to a keyless provider when the primary fails")
    dd.add_argument("--allow-fallback", dest="allow_fallback", action="store_true",
                    help=argparse.SUPPRESS)
    dd.set_defaults(allow_fallback=True)
    dd.add_argument("--cache", default="", help="cache directory (default: user cache)")
    dd.add_argument("--no-cache", action="store_true", help="disable the query cache")
    dd.add_argument("--ttl", type=int, default=86400, help="cache TTL in seconds")
    dd.add_argument("--timeout", type=int, default=20)
    dd.add_argument("--json", action="store_true")
    dd.add_argument("--apply", action="store_true",
                    help="record matched URLs in the finding's `related` list")
    dd.add_argument("--mark-duplicate", action="store_true",
                    help="set duplicate_of to the top match (requires --apply)")
    dd.set_defaults(func=cmd_dedupe)

    ss = sub.add_parser(
        "statespace",
        help="adversarial state-machine discovery: model -> hypotheses -> violations -> verdicts",
    )
    ss.add_argument("--fixture", help="a built-in local fixture (vulnerable or -guarded control)")
    ss.add_argument("--model", help="a SystemModel JSON or a ThreatModel JSON to adapt")
    ss.add_argument("--seed", type=int, default=0)
    ss.add_argument("--steps", type=int, default=6, help="max sequence length")
    ss.add_argument("--out")
    sssub = ss.add_subparsers(dest="sub", required=True)
    sssub.add_parser("strategies", help="list the hypothesis strategies").set_defaults(func=cmd_statespace)
    sssub.add_parser("model", help="print the target's security model").set_defaults(func=cmd_statespace)
    sssub.add_parser("hypotheses", help="generate falsifiable hypotheses").set_defaults(func=cmd_statespace)
    sssub.add_parser("explore", help="search for invariant-violating sequences").set_defaults(func=cmd_statespace)
    sssub.add_parser("discover", help="explore then independently verify each violation").set_defaults(func=cmd_statespace)

    ssk = sssub.add_parser("skills", help="list / run / write the adversarial skill library")
    ssk.add_argument("--run", metavar="SKILL_ID", help="run one skill against --fixture/--model")
    ssk.add_argument("--write", metavar="DIR", help="write the skills as Markdown into DIR")
    ssk.set_defaults(func=cmd_statespace)

    ssb = sssub.add_parser("benchmark", help="run the reproducible discovery benchmark")
    ssb.add_argument("--runs", type=int, default=200)
    ssb.add_argument("--baseline-runs", type=int, default=400)
    ssb.set_defaults(func=cmd_statespace)

    ssr = sssub.add_parser(
        "runtime",
        help="execute the engine against a real controlled local app (loopback HTTP)",
    )
    ssr.add_argument("--app", default="", help="the controlled local app to run against")
    ssr.add_argument("--list-apps", action="store_true", help="list the harness apps")
    ssr.add_argument("--declare", action="store_true",
                     help="print the app's auditable runtime model declaration instead of running")
    ssr.add_argument("--research", action="store_true",
                     help="after a finding, query the external-intelligence layer (You.com first)")
    ssr.add_argument("--cross-check", action="store_true",
                     help="also query the other configured providers and record disagreement")
    ssr.add_argument("--out")
    ssr.set_defaults(func=cmd_statespace)

    ssrb = sssub.add_parser(
        "runtime-bench",
        help="benchmark the runtime (executed) path against the in-memory baseline",
    )
    ssrb.add_argument("--out")
    ssrb.set_defaults(func=cmd_statespace)

    sse = sssub.add_parser(
        "evm",
        help="discover + independently verify against real external EVM bytecode "
             "(vendored Damn Vulnerable DeFi v4.1.0, OpenZeppelin Ethernaut and "
             "Euler V1 on a local anvil node)",
    )
    sse.add_argument("--case", default="", help="the external case to run")
    sse.add_argument("--list-cases", action="store_true", help="list the external EVM cases")
    sse.add_argument("--all", action="store_true", help="run every registered case")
    sse.add_argument("--no-verify", action="store_true", help="skip independent verification")
    sse.add_argument("--seed", type=int, default=0)
    sse.add_argument("--steps", type=int, default=6)
    sse.add_argument("--out")
    sse.set_defaults(func=cmd_statespace)

    sseb = sssub.add_parser(
        "evm-bench",
        help="fair comparison on the external EVM cases: guided vs random fuzzing vs "
             "the project's own upstream test, same bytecode and budget",
    )
    sseb.add_argument("--case", default="", help="one case, or omit for all")
    sseb.add_argument("--all", action="store_true", help="run every registered case")
    sseb.add_argument("--random-sequences", type=int, default=400,
                      help="random-fuzzer sequence budget per case")
    sseb.add_argument("--seed", type=int, default=0)
    sseb.add_argument("--steps", type=int, default=6)
    sseb.add_argument("--out")
    sseb.set_defaults(func=cmd_statespace)

    ssm = sssub.add_parser(
        "mempool",
        help="ordering (MEV) search: front-run / sandwich interleavings against a victim flow",
    )
    ssm.add_argument("scenario", nargs="?", default="list",
                     help="scenario name, or 'list' to enumerate")
    ssm.add_argument("--max-attacker-steps", type=int, default=3,
                     help="most attacker operations a candidate interleaving may use")
    ssm.add_argument("--max-orderings", type=int, default=4000,
                     help="budget on candidate interleavings to execute")
    ssm.add_argument("--out")
    ssm.set_defaults(func=cmd_statespace)

    disc = sub.add_parser(
        "discovery",
        help="historical-rediscovery engine: corpus -> benchmark -> misses -> economics -> Foundry PoC",
    )
    dsub = disc.add_subparsers(dest="sub", required=True)
    dsub.add_parser("corpus", help="corpus summary (cases, root causes, repos)").set_defaults(func=cmd_discovery)
    dsub.add_parser("cases", help="list every corpus case").set_defaults(func=cmd_discovery)
    dsub.add_parser("heldout", help="list the blind holdout cases").set_defaults(func=cmd_discovery)
    dc = dsub.add_parser("case", help="run one case through all three engines")
    dc.add_argument("case_id")
    dc.add_argument("--memory", action="store_true",
                    help="consume/grow the cross-target attack memory for this case")
    dc.add_argument("--memory-dir", default=None, help="attack memory JSONL path")
    dc.set_defaults(func=cmd_discovery)
    db = dsub.add_parser("benchmark", help="run the three-configuration benchmark")
    db.add_argument("--out")
    db.add_argument("--memory", action="store_true",
                    help="grow and consume the cross-target attack memory across cases")
    db.add_argument("--memory-dir", default=None, help="attack memory JSONL path")
    db.set_defaults(func=cmd_discovery)
    dm = dsub.add_parser("misses", help="classify every guided-engine miss by failing stage")
    dm.add_argument("--out")
    dm.set_defaults(func=cmd_discovery)
    de = dsub.add_parser("economic", help="profit/capital account for each detected violation")
    de.add_argument("--out")
    de.set_defaults(func=cmd_discovery)
    dsub.add_parser("economic-invariants", help="the economic-invariant catalogue").set_defaults(func=cmd_discovery)
    dsub.add_parser("foundry", help="run the real Foundry PoC suite (mission 3.G)").set_defaults(func=cmd_discovery)
    dfi = dsub.add_parser("foundry-invariant", help="run the Foundry invariant differential")
    dfi.add_argument("--out")
    dfi.set_defaults(func=cmd_discovery)

    dbb = dsub.add_parser("blind-benchmark",
                          help="four-engine comparison over the blind hold-out corpus")
    dbb.add_argument("--out")
    dbb.set_defaults(func=cmd_discovery)

    dcert = dsub.add_parser("certify",
                            help="prove (or bound) a candidate violation on a case or fixture")
    dcert.add_argument("target", help="a corpus/holdout case id, or a fixture name")
    dcert.add_argument("--mode", choices=["exhaustive", "concolic"], default="exhaustive",
                       help="bounded-exhaustive search, or guided concrete perturbation")
    dcert.add_argument("--depth", type=int, default=4, help="max sequence length (exhaustive)")
    dcert.add_argument("--max-states", type=int, default=200_000, help="state budget (exhaustive)")
    dcert.add_argument("--rounds", type=int, default=3, help="perturbation rounds (concolic)")
    dcert.add_argument("--out")
    dcert.set_defaults(func=cmd_discovery)

    dmem = dsub.add_parser("memory",
                           help="cross-target attack memory: summary, list, or seeds for a case")
    dmem.add_argument("action", choices=["summary", "list", "seed"])
    dmem.add_argument("target", nargs="?", default="", help="case id (for action=seed)")
    dmem.add_argument("--dir", default=None, help="attack memory JSONL path")
    dmem.add_argument("--min-score", type=float, default=0.35,
                      help="minimum structural similarity to transfer")
    dmem.set_defaults(func=cmd_discovery)

    dcp = dsub.add_parser("campaign",
                          help="adaptive discovery campaign against a local fixture (mission 06)")
    dcp.add_argument("--fixture", required=True,
                     help="fixture name (a development/holdout/hard pair) or a blind case id")
    dcp.add_argument("--steps", type=int, default=4, help="max sequence length")
    dcp.add_argument("--budget", type=int, default=2000, help="max sequences to execute")
    dcp.add_argument("--seed", type=int, default=0)
    dcp.add_argument("--control", help="control fixture name for the differential check")
    dcp.add_argument("--out")
    dcp.set_defaults(func=cmd_discovery)

    fnd = sub.add_parser("findings", help="persistent findings repository (document, search, verify, export)")
    fnd.add_argument("--dir", default="research/private/findings", help="repository directory")
    fnd.add_argument("--name", default="findings", help="repository log name")
    fsub = fnd.add_subparsers(dest="sub", required=True)

    fsub.add_parser("summary", help="bucket counts").set_defaults(func=cmd_findings)
    fsub.add_parser("sections", help="the ten required finding sections").set_defaults(func=cmd_findings)

    fa = fsub.add_parser("add", help="record a new finding from a JSON file")
    fa.add_argument("--file", required=True, help="finding JSON")
    fa.set_defaults(func=cmd_findings)

    fl = fsub.add_parser("list", help="search findings")
    fl.add_argument("--target"); fl.add_argument("--category"); fl.add_argument("--component")
    fl.add_argument("--severity"); fl.add_argument("--status"); fl.add_argument("--text")
    fl.set_defaults(func=cmd_findings)

    fs = fsub.add_parser("show", help="show one finding")
    fs.add_argument("--finding", required=True)
    fs.set_defaults(func=cmd_findings)

    fh = fsub.add_parser("history", help="the verdict/link history of one finding")
    fh.add_argument("--finding", required=True)
    fh.set_defaults(func=cmd_findings)

    fv = fsub.add_parser("set-verdict", help="change a finding's verdict (CONFIRMED is evidence-gated)")
    fv.add_argument("--finding", required=True)
    fv.add_argument("--verdict", required=True)
    fv.add_argument("--note", default="")
    fv.set_defaults(func=cmd_findings)

    fc = fsub.add_parser("confirm", help="evidence-gated confirmation against the evidence store")
    fc.add_argument("--finding", required=True)
    fc.add_argument("--evidence", default="research/private/evidence", help="evidence store dir")
    fc.add_argument("--deployment-truth", default="",
                    help="runtime-bound deployment truth JSON required for an address target")
    fc.add_argument("--note", default="")
    fc.set_defaults(func=cmd_findings)

    fk = fsub.add_parser("link", help="link two findings (additively)")
    fk.add_argument("--finding", required=True)
    fk.add_argument("--other", required=True)
    fk.add_argument("--duplicate", action="store_true", help="record a duplicate relationship")
    fk.set_defaults(func=cmd_findings)

    fe = fsub.add_parser("export", help="export one finding as Markdown, JSON or SARIF")
    fe.add_argument("--finding", required=True)
    fe.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    fe.add_argument("--out")
    fe.set_defaults(func=cmd_findings)

    fsar = fsub.add_parser("sarif", help="export the whole repository as SARIF 2.1.0")
    fsar.add_argument("--out")
    fsar.set_defaults(func=cmd_findings)

    fr = fsub.add_parser("report", help="consolidated research report over all findings")
    fr.add_argument("--out")
    fr.set_defaults(func=cmd_findings)

    fi = fsub.add_parser("integrity", help="verify the findings log hash chain")
    fi.add_argument("--key-path")
    fi.add_argument("--require-signatures", action="store_true")
    fi.set_defaults(func=cmd_findings)

    bl = sub.add_parser(
        "baseline",
        help="content-addressed finding baseline (new/resolved/changed)",
    )
    bl.add_argument("--findings", default="research/private/findings")
    bl.add_argument("--name", default="findings")
    bsub = bl.add_subparsers(dest="sub", required=True)
    bc = bsub.add_parser("create", help="write a baseline JSON document")
    bc.add_argument("--out", required=True)
    bc.set_defaults(func=cmd_baseline)
    bd = bsub.add_parser("compare", help="compare the repository against a baseline")
    bd.add_argument("--baseline", required=True)
    bd.add_argument("--json", action="store_true")
    bd.add_argument("--fail-on-new", action="store_true",
                    help="exit 1 when a new finding appears")
    bd.set_defaults(func=cmd_baseline)

    vr = sub.add_parser("version", help="installed version, interpreter and package root")
    vr.add_argument("--json", action="store_true")
    vr.set_defaults(func=cmd_version)

    inf = sub.add_parser("info", help="product summary: counts, capability headline and paths")
    inf.add_argument("--json", action="store_true")
    inf.set_defaults(func=cmd_info)

    ini = sub.add_parser("init", help="scaffold a workspace (authorization fails closed)")
    ini.add_argument("dir", nargs="?", default=".", help="workspace directory (default: .)")
    ini.add_argument("--force", action="store_true", help="replace generated files")
    ini.add_argument("--json", action="store_true")
    ini.set_defaults(func=cmd_init)

    dem = sub.add_parser("demo", help="offline reference pipeline: fuzz -> finding -> SARIF -> baseline")
    dem.add_argument("--dir", default="research/private/demo", help="demo workspace")
    dem.add_argument("--runs", type=int, default=300)
    dem.add_argument("--steps", type=int, default=10)
    dem.add_argument("--json", action="store_true")
    dem.set_defaults(func=cmd_demo)

    gui = sub.add_parser("guide", help="grouped command list")
    gui.set_defaults(func=cmd_guide)

    dr = sub.add_parser("doctor", help="portability and health check")
    dr.add_argument("--registry", default=str(Path.home() / ".blackheart/tools/registry.json"))
    dr.add_argument("--out")
    dr.add_argument("--json", action="store_true", help="print the checks as JSON")
    dr.add_argument("--require-toolchain", action="store_true",
                    help="fail if forge/solc/anvil are not resolvable now")
    dr.set_defaults(func=cmd_doctor)

    # -- engine integration layer (Strix / Shannon / PentAGI) ------------- #
    en = sub.add_parser(
        "engines",
        help="external engine integration (Strix, Shannon, PentAGI): discover, run, correlate",
    )
    en.add_argument("--workdir", default="research/private/engines",
                    help="workspace for engine runs and persisted state")
    en_common = argparse.ArgumentParser(add_help=False)
    en_common.add_argument("--workdir", default=argparse.SUPPRESS,
                           help="workspace for engine runs and persisted state")
    ensub = en.add_subparsers(dest="sub", required=True)

    enl = ensub.add_parser("list", parents=[en_common],
                           help="list known engines, their state, version and license")
    enl.add_argument("--json", action="store_true")
    enl.set_defaults(func=cmd_engines)

    enc = ensub.add_parser("capabilities", parents=[en_common],
                           help="discover one engine's capabilities")
    enc.add_argument("--engine", required=True)
    enc.add_argument("--json", action="store_true")
    enc.set_defaults(func=cmd_engines)

    env = ensub.add_parser("verify", parents=[en_common],
                           help="health + configuration check for one or all engines")
    env.add_argument("--engine", help="one engine (default: all)")
    env.set_defaults(func=cmd_engines)

    enst = ensub.add_parser("stage", parents=[en_common],
                            help="run Echidna/Medusa/Halmos over a source tree behind the gate")
    enst.add_argument("--source", required=True, help="Solidity project or file to analyse")
    enst.add_argument("--engines", help="comma-separated (default: echidna,medusa,halmos)")
    enst.add_argument("--compatibility", metavar="RECORD",
                      help="compatibility record bound to this target (required to run)")
    enst.add_argument("--timeout", type=float, default=0.0,
                      help="per-engine wall-clock budget in seconds")
    enst.add_argument("--generate-harness", action="store_true",
                      help="generate an Echidna/Medusa property harness from the "
                           "recovered surface and run the engine against it")
    enst.add_argument("--harness-contract", default="",
                      help="contract to model (default: first supported surface)")
    enst.add_argument("--harness-asset", default="",
                      help="asset contract for an ERC4626-shaped target")
    enst.add_argument("--harness-template", default="",
                      help="auto or a template name (see docs/HARNESS.md)")
    enst.add_argument("--harness-control", default="",
                      help="control contract for a differential template")
    enst.add_argument("--harness-oracle", default="",
                      help="target oracle for the oracle-manipulation template")
    enst.add_argument("--harness-control-oracle", default="",
                      help="control oracle for the oracle-manipulation template")
    enst.add_argument("--target-component", default="",
                      help="component name the compatibility record was verified against")
    enst.add_argument("--repository", default="",
                      help="repository identity for a wildcard compatibility record")
    enst.add_argument("--commit", default="")
    enst.add_argument("--json", action="store_true")
    enst.set_defaults(func=cmd_engines)

    enr = ensub.add_parser("run", parents=[en_common],
                           help="run an authorization-gated multi-engine assessment")
    enr.add_argument("--target", required=True, help="target URL or local path")
    enr.add_argument("--engines", help="comma-separated engines (default: all available)")
    enr.add_argument("--authz", help="authorization record JSON (required for a real target)")
    enr.add_argument("--asset", help="asset id within the authorization record")
    enr.add_argument("--allow-local", action="store_true",
                     help="opt in to a local/disposable target (bypasses the remote authz gate)")
    enr.add_argument("--options",
                     help="per-engine options: inline JSON or the path of a JSON file")
    enr.add_argument("--report", help="write reports to this directory")
    enr.add_argument("--engagement", help="engagement name for the report")
    enr.add_argument("--compatibility", metavar="RECORD",
                     help="language-aware compatibility record (JSON) for this target")
    enr.set_defaults(func=cmd_engines)

    enh = ensub.add_parser("health", parents=[en_common],
                           help="probe engines and record the series (--record/--history)")
    enh.add_argument("--engine", help="one engine (default: all)")
    enh.add_argument("--record", action="store_true",
                     help="append this probe to the health series")
    enh.add_argument("--history", type=int, default=0, metavar="N",
                     help="print the newest N recorded samples and their regressions")
    enh.add_argument("--regressions", action="store_true",
                     help="exit 2 if any stored transition is a regression")
    enh.add_argument("--store", help="health series path (default $BLACKHEART_ENGINE_HEALTH "
                                     "or ~/.blackheart/engine-health.jsonl)")
    enh.add_argument("--json", action="store_true")
    enh.set_defaults(func=cmd_engines)

    enbn = ensub.add_parser("bench", parents=[en_common],
                            help="per-engine recall/precision on a labelled corpus")
    enbn.add_argument("--corpus", default="benchmarks/engines",
                      help="corpus directory holding manifest.json")
    enbn.add_argument("--engines", help="comma-separated (default: slither,semgrep,codeql)")
    enbn.add_argument("--compatibility", metavar="RECORD",
                      help="compatibility record bound to the corpus")
    enbn.add_argument("--self-test", action="store_true",
                      help="use the repository's own self-test authority (in-repo corpus)")
    enbn.add_argument("--repository", default="",
                      help="repository identity the corpus declares (self-test needs it)")
    enbn.add_argument("--commit", default="")
    enbn.add_argument("--codeql-license", default="",
                      help="the declared licence for a CodeQL run (e.g. open-source)")
    enbn.add_argument("--workers", type=int, default=1)
    enbn.add_argument("--budget-seconds", type=float, default=0.0,
                      help="wall-clock budget for each case")
    enbn.add_argument("--engine-timeout", type=float, default=0.0,
                      help="per-engine timeout inside a case")
    enbn.add_argument("--out", help="store the result JSON (routing can consult it)")
    enbn.add_argument("--fail-on-miss", action="store_true",
                      help="exit 2 when a declared engine misses a labelled case")
    enbn.add_argument("--json", action="store_true")
    enbn.set_defaults(func=cmd_engines)

    enrt = ensub.add_parser("routing", parents=[en_common],
                            help="which engines can exercise an attack class, and why not")
    enrt.add_argument("--class", dest="attack_class", default="",
                      help="objective category from the class ledger (e.g. callback-reentrancy)")
    enrt.add_argument("--engines", help="comma-separated (default: all known)")
    enrt.add_argument("--target-types", default="",
                      help="comma-separated target types the tree provides")
    enrt.add_argument("--model-gaps", default="",
                      help="comma-separated constructs from `blackheart model-gaps`")
    enrt.add_argument("--bench", help="a stored `engines bench` result to rank by")
    enrt.add_argument("--json", action="store_true")
    enrt.set_defaults(func=cmd_engines)

    ens = ensub.add_parser("status", parents=[en_common],
                           help="run state + per-engine health snapshot")
    ens.set_defaults(func=cmd_engines)

    enca = ensub.add_parser("cancel", parents=[en_common],
                            help="request cancellation of a running assessment")
    enca.set_defaults(func=cmd_engines)

    enf = ensub.add_parser("findings", parents=[en_common],
                           help="the normalized clusters from the last run")
    enf.set_defaults(func=cmd_engines)

    end = ensub.add_parser("document", parents=[en_common],
                           help="persist the last run's clusters into the findings repository")
    end.add_argument("--findings-dir", default="research/private/findings")
    end.add_argument("--name", default="findings")
    end.set_defaults(func=cmd_engines)

    enb = ensub.add_parser("bootstrap", parents=[en_common],
                           help="install the pinned Solidity engine toolchain")
    enb.add_argument("--engine", help="one engine (default: all)")
    enb.add_argument("--python", help="interpreter used to build the venvs")
    enb.add_argument("--check", action="store_true",
                     help="report the toolchain state without installing")
    enb.add_argument("--json", action="store_true")
    enb.set_defaults(func=cmd_engines)

    endoc = ensub.add_parser("doctor", parents=[en_common],
                             help="verify installed engines against the pinned manifest")
    endoc.add_argument("--engine", help="one engine (default: all)")
    endoc.add_argument("--json", action="store_true")
    endoc.set_defaults(func=cmd_engines)

    enrp = ensub.add_parser("report", parents=[en_common],
                            help="render the unified report (md/json/sarif)")
    enrp.add_argument("--out", default="research/private/engines/report")
    enrp.add_argument("--format", default="md,json,sarif")
    enrp.add_argument("--stdout", action="store_true", help="print instead of writing files")
    enrp.add_argument("--engagement")
    enrp.set_defaults(func=cmd_engines)

    dm = sub.add_parser("demonstrate", help="drive one vulnerable/guarded pair through the full pipeline")
    dm.add_argument("--pair", default="lending-oracle/lending-oracle-guarded",
                    help="vulnerable/guarded target pair (see: blackheart targets)")
    dm.add_argument("--runs", type=int, default=400)
    dm.add_argument("--steps", type=int, default=10)
    dm.add_argument("--seed", type=int, default=0)
    dm.add_argument("--workdir", default="research/private/demonstration")
    dm.set_defaults(func=cmd_demonstrate)

    ah = sub.add_parser(
        "adversarial",
        help="run the multi-engine adversarial harness (forge/invariants/echidna/medusa/halmos/mythril/slither)",
    )
    ah.add_argument("--workdir", default="research/private/adversarial-engagement")
    ah.add_argument("--fast", action="store_true",
                    help="run only forge PoC + invariants (skip symbolic/fuzzing engines)")
    ah.set_defaults(func=cmd_adversarial)

    ch = sub.add_parser("chain", help="list or execute the executable attack-chain database")
    ch.add_argument("--list", action="store_true", help="list every executable chain")
    ch.add_argument("--run", help="chain id to execute (see --list)")
    ch.add_argument("--out")
    ch.set_defaults(func=cmd_chain)

    rg = sub.add_parser("regress", help="emit a deterministic regression test for a counterexample")
    rg.add_argument("--target", choices=_target_choices(), default="vulnerable")
    rg.add_argument("--runs", type=int, default=300)
    rg.add_argument("--steps", type=int, default=10)
    rg.add_argument("--seed", type=int, default=0)
    rg.add_argument("--out", default="research/private/regressions")
    rg.set_defaults(func=cmd_regress)

    fg = sub.add_parser("forge-gen", help="render a runnable Foundry test from an executable chain")
    fg.add_argument("--chain", default="erc4626-first-depositor-inflation")
    fg.add_argument("--harness", default="harnesses/erc4626")
    fg.add_argument("--out")
    fg.set_defaults(func=cmd_forge_gen)

    sc = sub.add_parser("scope", help="record / check dated engagement-authorization evidence")
    sc.add_argument("--file", help="authorization record JSON to record")
    sc.add_argument("--check", help="existing record JSON to evaluate")
    sc.add_argument("--asset", help="asset to check (with --check)")
    sc.add_argument("--registry", default="research/private/authz/registry.jsonl")
    sc.add_argument("--evidence", default="research/private/authz/evidence")
    sc.add_argument("--allow", action="append",
                    help="allow pattern to match an asset against (repeatable); "
                         "with --asset, prints a deterministic scope decision")
    sc.add_argument("--exclude", action="append",
                    help="exclude pattern (repeatable; used with --allow)")
    sc.add_argument("--excluded-class", action="append",
                    help="a vulnerability class the program excludes (repeatable; "
                         "used with --allow to report class_allowed)")
    sc.set_defaults(func=cmd_scope)

    el = sub.add_parser("eligibility", help="rank candidate bounty programs and gate entry (mission 5/7)")
    esub = el.add_subparsers(dest="sub", required=True)
    ee = esub.add_parser("evaluate", help="evaluate + rank candidate programs from a registry")
    ee.add_argument("--file", required=True, help="eligibility registry JSON (one program or {programs:[...]})")
    ee.add_argument("--out", help="write the verdict list to a JSON file")
    ee.set_defaults(func=cmd_eligibility_evaluate)
    ec = esub.add_parser("to-scope", help="emit an authorization record for the top viable program")
    ec.add_argument("--file", required=True)
    ec.add_argument("--program", help="program name to emit (default: top viable)")
    ec.add_argument("--out", required=True, help="path to write the AuthorizationRecord JSON")
    ec.set_defaults(func=cmd_eligibility_to_scope)
    cf = sub.add_parser("conformance", help="passively check documented HyperCore API invariants")
    cf.add_argument("--base", default="https://api.hyperliquid-testnet.xyz",
                    help="info API base URL (default: testnet)")
    cf.add_argument("--limit", type=int, default=40, help="max outcomes to book-check")
    cf.add_argument("--ledger-only", action="store_true", help="skip outcome-book checks")
    cf.add_argument("--books-only", action="store_true", help="skip borrow/lend checks")
    cf.set_defaults(func=cmd_conformance)

    av = sub.add_parser("agents-verify", help="verify skills/agents are discoverable via the agent-server")
    av.add_argument("--out")
    av.set_defaults(func=cmd_agents_verify)

    pv = sub.add_parser("provision", help="create the .openhands skills/agents discovery layout")
    pv.add_argument("--root", help="repository root (default: the installed package's root)")
    pv.set_defaults(func=cmd_provision)
    fk = sub.add_parser("fork", help="real-target fork harnesses (in-scope source on a local fork)")
    fsub = fk.add_subparsers(dest="sub", required=True)

    ft = fsub.add_parser("targets", help="list real-target fork harnesses")
    ft.add_argument("--out")
    ft.set_defaults(func=cmd_fork_targets)

    ff = fsub.add_parser("fetch", help="vendor the real in-scope source for a target")
    ff.add_argument("--target", required=True)
    ff.set_defaults(func=cmd_fork_fetch)

    fr = fsub.add_parser("run", help="run smoke + adversarial + invariant fork tests")
    fr.add_argument("--target", required=True)
    fr.add_argument("--runs", type=int, default=48)
    fr.add_argument("--depth", type=int, default=40)
    fr.add_argument("--timeout", type=int, default=900)
    fr.add_argument("--workdir", default="research/private/fork")
    fr.set_defaults(func=cmd_fork_run)

    fv = fsub.add_parser("verify", help="independent verification of the documented trust boundary")
    fv.add_argument("--target", required=True)
    fv.set_defaults(func=cmd_fork_verify)

    fl = fsub.add_parser("ledger", help="show the engagement hypothesis ledger for a target")
    fl.add_argument("--target", required=True)
    # Must match where `fork run` writes: <workdir>/ledger, and workdir defaults
    # to research/private/fork (see cmd_fork_run / --workdir).
    fl.add_argument("--ledger-dir", default="research/private/fork/ledger")
    fl.add_argument("--out")
    fl.set_defaults(func=cmd_fork_ledger)

    ga = sub.add_parser("gha-analyze", help="detect reachable GitHub Actions attack chains")
    ga.add_argument("path", help="a workflow file, a repository, or a directory of repositories")
    ga.add_argument("--json", action="store_true", help="emit JSON instead of text")
    ga.set_defaults(func=cmd_gha_analyze)

    gb = sub.add_parser("gha-bench", help="benchmark the GitHub Actions analyzer")
    gb.add_argument("--corpus", help="optional real repository/corpus to scan too")
    gb.add_argument("--json", action="store_true")
    gb.set_defaults(func=cmd_gha_bench)

    # -- evolving research engine --------------------------------------- #
    rs = sub.add_parser("research", help="persistent searchable research memory")
    rs.add_argument("--dir", default="research/private/memory")
    rs.add_argument("--engagement", default="research")
    rss = rs.add_subparsers(dest="sub", required=True)
    rss.add_parser("summary", help="bucket counts").set_defaults(func=cmd_research)
    rsearch = rss.add_parser("search", help="retrieve relevant records")
    rsearch.add_argument("--target", default="")
    rsearch.add_argument("--vclass", default="")
    rsearch.add_argument("--text", default="")
    rsearch.add_argument("--status", default=None)
    rsearch.set_defaults(func=cmd_research)
    rexp = rss.add_parser("export", help="markdown dump by bucket")
    rexp.add_argument("--out")
    rexp.set_defaults(func=cmd_research)
    rss.add_parser("integrity", help="re-hash stored records").set_defaults(func=cmd_research)
    rrec = rss.add_parser("record", help="append a research record from JSON")
    rrec.add_argument("--file", required=True)
    rrec.set_defaults(func=cmd_research)

    rcamp = rss.add_parser(
        "campaign",
        help="auto-activated adversarial campaign: model a tree and run the "
             "whole hypothesis -> experiment -> verify -> novelty loop, no "
             "manual class selection")
    rcamp.add_argument("--source", required=True, help="a .sol file or source tree")
    rcamp.add_argument("--contract", default="", help="the contract to model")
    rcamp.add_argument("--control", default="",
                       help="a guarded twin modelled the same way for corroboration")
    rcamp.add_argument("--known-issue", action="append", default=[],
                       help="a known-issue text (repeatable) for the novelty comparison")
    rcamp.add_argument("--depth", type=int, default=4, help="certifier depth")
    rcamp.add_argument("--budget", type=int, default=200_000, help="search budget")
    rcamp.add_argument("--memory", default="research/private/research",
                       help="research-memory dir the campaign persists to")
    rcamp.add_argument("--no-persist", action="store_true",
                       help="do not write outcomes to the research memory")
    rcamp.add_argument("--json", action="store_true")
    rcamp.set_defaults(func=cmd_research_campaign)

    rd = rss.add_parser(
        "deployed",
        help="research a real deployed contract at a pinned block (read-only by default)",
    )
    rd.add_argument("address", help="contract address to research")
    rd.add_argument("--block", type=int,
                    help="block to pin (default: pin the current head at retrieval time)")
    rd.add_argument("--rpc", help="JSON-RPC endpoint (default: a free public endpoint)")
    rd.add_argument("--execute", action="store_true",
                    help="also run the candidate sequence on an isolated local fork")
    rd.add_argument("--experiment-id", help="stable id for the evidence record")
    rd.add_argument("--compatibility", metavar="RECORD",
                    help="language-aware compatibility record (JSON); required for "
                         "--execute, which runs a sequence on a fork")
    rd.add_argument("--json", action="store_true")
    rd.set_defaults(func=cmd_research_deployed)

    hy = sub.add_parser("hypothesis", help="rank and select the next investigation")
    hy.add_argument("--profile", required=True)
    hy.add_argument("--memory", help="research-memory dir to consult")
    hy.add_argument("--engagement", default="research")
    hy.add_argument("--surface", action="store_true", help="use the surface-aware strategy")
    hy.add_argument("--threat-model", help="threat-model JSON; gates and steers hunting (P1)")
    hy.add_argument("--new-evidence", action="store_true",
                    help="allow revisiting a disproven hypothesis")
    hy.add_argument("--out")
    hy.set_defaults(func=cmd_hypothesis)

    rd = sub.add_parser("readiness", help="live readiness for a source mission")
    rd.add_argument("--path", help="Solidity file or source tree")
    rd.add_argument("--policy", help="published policy text to bind the address scope")
    rd.add_argument("--abi", help="deployed ABI JSON for a fork harness")
    rd.add_argument("--address", default="")
    rd.add_argument("--chain-id", type=int, default=1)
    rd.set_defaults(func=cmd_readiness)

    mn = sub.add_parser("mine", help="mine falsifiable invariants from Solidity source")
    mn.add_argument("path")
    mn.add_argument("--out")
    mn.add_argument("--json", action="store_true")
    mn.set_defaults(func=cmd_mine)

    hz = sub.add_parser("hypothesize", help="P2: generate falsifiable hypotheses from a threat model")
    hz.add_argument("--profile", required=True)
    hz.add_argument("--threat-model", required=True, help="validated threat-model JSON (P1)")
    hz.add_argument("--memory", help="research-memory dir to consult for novelty/evidence")
    hz.add_argument("--engagement", default="research")
    hz.add_argument("--tools", help="comma-separated available tool names (feasibility scoring)")
    hz.add_argument("--scope-reference", help="official scope reference recorded on each hypothesis")
    hz.add_argument("--store", help="append-only dir to persist the generation (incl. rejections)")
    hz.add_argument("--summary", action="store_true", help="print only the summary + next hypothesis")
    hz.add_argument("--out")
    hz.set_defaults(func=cmd_hypothesize)

    iv = sub.add_parser("investigate", help="P3: resumable investigation workflow")
    ivs = iv.add_subparsers(dest="sub", required=True)
    iv.add_argument("--dir", default="research/private/investigations")
    iv.add_argument("--name", default="investigations")
    ivl = ivs.add_parser("list", help="list investigations and their stage/status")
    ivl.set_defaults(func=cmd_investigate)
    ivsh = ivs.add_parser("show", help="show one investigation's full state")
    ivsh.add_argument("investigation")
    ivsh.set_defaults(func=cmd_investigate)
    ivr = ivs.add_parser("run", help="start (or resume) an investigation for a hypothesis")
    ivr.add_argument("--hypothesis", required=True, help="P2 hypothesis JSON")
    ivr.add_argument("--authz", help="dated authorization record JSON (required to reproduce)")
    ivr.add_argument("--scope-reference")
    ivr.set_defaults(func=cmd_investigate)
    ivv = ivs.add_parser("verify", help="verify the investigation log's hash chain (exit 1 on tamper)")
    ivv.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    ivv.add_argument("--require-signatures", action="store_true",
                     help="fail if the log is not signed with a key")
    ivv.add_argument("--checkpoint", help="a checkpoint file to detect tail truncation")
    ivv.set_defaults(func=cmd_investigate)
    ivc = ivs.add_parser("checkpoint", help="write a signed head checkpoint for the log")
    ivc.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    ivc.add_argument("--out", help="where to write the checkpoint (default: <dir>/<name>.checkpoint.json)")
    ivc.set_defaults(func=cmd_investigate)
    ivk = ivs.add_parser("keygen", help="generate an HMAC signing key outside the log")
    ivk.add_argument("--out", help="where to write the key (default: <dir>/integrity-key.json)")
    ivk.set_defaults(func=cmd_investigate)

    tm = sub.add_parser("threatmodel", help="protocol intelligence: threat model + impact selection (P1)")
    tms = tm.add_subparsers(dest="sub", required=True)
    tmc = tms.add_parser("catalog", help="list the canonical impact catalogue")
    tmc.add_argument("--out")
    tmc.set_defaults(func=cmd_threatmodel)
    tmsc = tms.add_parser("scaffold", help="bootstrap a threat model from a target profile")
    tmsc.add_argument("--profile", required=True)
    tmsc.add_argument("--revision", default="")
    tmsc.add_argument("--impact", action="append",
                      help="select an impact id (repeatable); see `threatmodel catalog`")
    tmsc.add_argument("--out")
    tmsc.set_defaults(func=cmd_threatmodel)
    tmck = tms.add_parser("check", help="report a threat model's missing required elements")
    tmck.add_argument("--model", required=True)
    tmck.set_defaults(func=cmd_threatmodel)
    tmst = tms.add_parser("steer", help="show the objective order selected impacts produce")
    tmst.add_argument("--profile", required=True)
    tmst.add_argument("--model", required=True)
    tmst.add_argument("--out")
    tmst.set_defaults(func=cmd_threatmodel)

    tc = sub.add_parser("tactics", help="learned attack tactics: ingest, compose, match")
    tcs = tc.add_subparsers(dest="sub", required=True)

    def _tactic_args(parser, *, needs_source=False, needs_id=False):
        parser.add_argument("--corpus", default=None,
                            help="the corpus file (default ~/.blackheart/tactics/corpus.json)")
        parser.add_argument("--json", action="store_true")
        parser.add_argument("--cache", default="", help="the feed cache directory")
        if needs_source:
            parser.add_argument("--source", required=True,
                                help="a tree to match the corpus against")
        if needs_id:
            parser.add_argument("--id", required=True, help="a tactic id to explain")

    _st = tcs.add_parser("status", help="what the corpus knows, and its gaps")
    _tactic_args(_st)
    _st.set_defaults(func=cmd_tactics, sub="status")
    _ing = tcs.add_parser("ingest", help="read the public feeds and merge what they teach")
    _tactic_args(_ing)
    _ing.add_argument("--offline", action="store_true",
                      help="use only what is cached; a missing feed is SOURCE_UNAVAILABLE")
    _ing.add_argument("--limit", type=int, default=None,
                      help="how many registry entries to read per ingest")
    _ing.set_defaults(func=cmd_tactics, sub="ingest")
    _cmp = tcs.add_parser("compose", help="record new A-then-B tactics from what is known")
    _tactic_args(_cmp)
    _cmp.add_argument("--max-chains", type=int, default=40)
    _cmp.add_argument("--save", action="store_true", help="persist composed tactics")
    _cmp.set_defaults(func=cmd_tactics, sub="compose")
    _mat = tcs.add_parser("match", help="which learned tactics apply to this tree")
    _tactic_args(_mat, needs_source=True)
    _mat.set_defaults(func=cmd_tactics, sub="match")
    _gap = tcs.add_parser("gaps", help="what the corpus cannot use, and the nearest model")
    _tactic_args(_gap)
    _gap.set_defaults(func=cmd_tactics, sub="gaps")
    _edg = tcs.add_parser("edges", help="the class pairs the documents support")
    _tactic_args(_edg)
    _edg.add_argument("--min-support", type=int, default=2,
                      help="distinct documents a pair must appear in")
    _edg.set_defaults(func=cmd_tactics, sub="edges")
    _exp = tcs.add_parser("explain", help="one tactic, with its provenance and probe")
    _tactic_args(_exp, needs_id=True)
    _exp.set_defaults(func=cmd_tactics, sub="explain")

    pp = sub.add_parser(
        "solve",
        help="plan backwards from a refused guard, and certify the plan it finds")
    pp.add_argument("--source", required=True, help="a local source tree or file")
    pp.add_argument("--contract", default="", help="a single root contract")
    pp.add_argument("--auto-install", dest="auto_install", action="store_true",
                    default=None,
                    help="install what the tree's stack needs (default: on)")
    pp.add_argument("--no-auto-install", dest="auto_install", action="store_false",
                    help="never install a missing tool; name it as a gap")
    pp.add_argument("--protocol", action="store_true",
                    help="compose the tree's contracts before planning")
    pp.add_argument("--goal", action="append", default=[],
                    help="the operation the plan ends on (repeatable; default: every "
                         "modelled operation)")
    pp.add_argument("--depth", type=int, default=6,
                    help="how far back the planner chains operations (default 6)")
    pp.add_argument("--attempts", type=int, default=20_000,
                    help="attempt cap for the planner (default 20,000)")
    pp.add_argument("--budget", type=float, default=180.0,
                    help="wall-clock seconds for the whole solve (default 180; "
                         "0 = no budget -- the pipeline's own enumeration runs "
                         "first, so an unbounded solve on a deep target appears "
                         "to hang)")
    pp.add_argument("--certify-depth", type=int, default=2, dest="certify_depth",
                    help="forward-certifier depth run first (default 2: the planner "
                         "is the escalation, not the first search)")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_solve)

    ps = sub.add_parser("pursue", help="work a target until proven, and name what is unseen")
    ps.add_argument("--source", required=True, help="a local source tree or file")
    ps.add_argument("--contract", default="", help="a single root contract")
    ps.add_argument("--control-source", default="", help="the guarded twin tree")
    ps.add_argument("--control-contract", default="", help="the guarded twin contract")
    ps.add_argument("--rounds", type=int, default=3,
                    help="bounded escalation rounds (depth rises each round)")
    ps.add_argument("--depth", type=int, default=2, help="the first round's depth")
    ps.add_argument("--budget-seconds", type=float, default=300.0,
                    help="the whole pursuit's wall-clock budget")
    ps.add_argument("--time-budget", type=float, default=120.0,
                    help="one round's budget")
    ps.add_argument("--learn", action="store_true",
                    help="read the public tactic feeds first, then pursue")
    ps.add_argument("--cache", default="", help="the feed cache directory")
    ps.add_argument("--offline", action="store_true")
    ps.add_argument("--poc", action="store_true", help="render and run a Foundry PoC")
    ps.add_argument("--protocol", action="store_true", help="compose the tree's contracts")
    ps.add_argument("--in-scope", action="store_true",
                    help="the target is inside the authorized program's scope")
    ps.add_argument("--scope-reference", default="",
                    help="the program/policy the scope is declared against")
    ps.add_argument("--authorized-by", default="",
                    help="who authorized this engagement (required to reach CONFIRMED)")
    ps.add_argument("--require-independent-engine", action="store_true",
                    help="refuse a same-engine replay as a confirmation")
    ps.add_argument("--out", default="", help="write the result JSON here")
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_pursue)

    pt = sub.add_parser(
        "patch",
        help="derive the minimal control a certified witness implies, and prove it")
    pt.add_argument("--source", required=True, help="a local source tree or file")
    pt.add_argument("--contract", default="", help="a single root contract")
    pt.add_argument("--depth", type=int, default=3,
                    help="bounded-exhaustive search depth for the witness")
    pt.add_argument("--max-sequences", type=int, default=1_000_000,
                    help="sequence budget; a truncated search says so instead "
                         "of reading as 'no witness'")
    pt.add_argument("--out", default="", help="write the result JSON here")
    pt.add_argument("--write-control", default="",
                    help="render the proven patch into the target's source and "
                         "write the patched tree here, so a PoC runs a derived "
                         "control instead of a supplied twin")
    pt.add_argument("--json", action="store_true")
    pt.set_defaults(func=cmd_patch)

    ln = sub.add_parser("learn", help="self-improvement: benchmark and adopt a strategy")
    lns = ln.add_subparsers(dest="sub", required=True)
    lb = lns.add_parser("bench", help="baseline vs surface-aware benchmark")
    lb.add_argument("--out")
    lb.set_defaults(func=cmd_learn)
    lns.add_parser("propose", help="show the proposed improvement").set_defaults(func=cmd_learn)
    lb = lns.add_parser(
        "bounty",
        help="learn from bounty outcomes: strategy order and class priors")
    lb.add_argument("--events", default="",
                    help="scoreboard root holding outcomes.jsonl")
    lb.add_argument("--findings", default="",
                    help="findings repository root")
    lb.add_argument("--write", default="",
                    help="write the lessons here (default $BLACKHEART_BOUNTY_LESSONS)")
    lb.add_argument("--json", action="store_true")
    lb.set_defaults(func=cmd_learn)
    ll = lns.add_parser(
        "loop",
        help="continuous learning: re-derive only when the outcome ledger moved")
    ll.add_argument("--events", default="",
                    help="scoreboard root holding outcomes.jsonl")
    ll.add_argument("--findings", default="",
                    help="findings repository root")
    ll.add_argument("--write", default="",
                    help="lessons file (default $BLACKHEART_BOUNTY_LESSONS)")
    ll.add_argument("--history", default="",
                    help="hash-chained history log (default beside the lessons)")
    ll.add_argument("--json", action="store_true")
    ll.set_defaults(func=cmd_learn)
    ld = lns.add_parser("demo", help="demonstrate the full learning loop")
    ld.add_argument("--out", help="directory to write the emitted regression test")
    ld.set_defaults(func=cmd_learn)

    qq = sub.add_parser("queue", help="resumable research queue")
    qqs = qq.add_subparsers(dest="sub", required=True)
    qq.add_argument("--dir", default="research/private/queue")
    qq.add_argument("--name", default="queue")
    qqs.add_parser("summary", help="queue state counts").set_defaults(func=cmd_queue)
    qqs.add_parser("plan", help="what would run next, and why").set_defaults(func=cmd_queue)
    qqs.add_parser("next", help="dequeue the next authorized entry").set_defaults(func=cmd_queue)

    sc = sub.add_parser("schedule", help="durable autonomous execution scheduler")
    sc.add_argument("--dir", default="research/private/scheduler")
    sc.add_argument("--name", default="jobs")
    sc.add_argument("--lease-seconds", type=float, default=1800.0,
                    help="how long a claim owns a job before it may be reclaimed; "
                         "must exceed the slowest expected job, since run_once does "
                         "not heartbeat a running executor")
    sc.add_argument("--max-attempts", type=int, default=5,
                    help="default execution attempt budget for new jobs")
    sc.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    sc.add_argument(
        "--authz",
        help="authorization record JSON re-read at claim and execution time. Pass "
             "the same file the ingress uses so a scope withdrawal between "
             "acceptance and execution blocks the job; without it the worker can "
             "only see the snapshot stored at enqueue",
    )
    scs = sc.add_subparsers(dest="sub", required=True)

    sa = scs.add_parser("add", help="enqueue a job (deduplicated by --key)")
    sa.add_argument("--kind", required=True, choices=["hunt", "investigate"])
    sa.add_argument("--target", required=True)
    sa.add_argument("--asset", required=True)
    sa.add_argument("--authz", required=True, help="authorization record JSON")
    sa.add_argument("--payload", help="executor payload JSON")
    sa.add_argument("--key", default="", help="idempotency key (dedupe repeated triggers)")
    sa.add_argument("--priority", type=int, default=0)
    sa.add_argument("--scope-reference", default="")
    sa.set_defaults(func=cmd_schedule)

    sr = scs.add_parser("run", help="recover stale leases, then drain runnable jobs")
    sr.add_argument("--owner", default="blackheart-scheduler")
    sr.add_argument("--max-jobs", type=int, default=100)
    sr.set_defaults(func=cmd_schedule)

    so = scs.add_parser("once", help="claim and run a single job")
    so.add_argument("--owner", default="blackheart-scheduler")
    so.set_defaults(func=cmd_schedule)

    sl = scs.add_parser("list", help="list jobs, optionally filtered by state")
    sl.add_argument("--state")
    sl.set_defaults(func=cmd_schedule)

    ssh = scs.add_parser("show", help="show a job's full record")
    ssh.add_argument("job")
    ssh.set_defaults(func=cmd_schedule)

    shy = scs.add_parser("history", help="show a job's event history")
    shy.add_argument("job")
    shy.set_defaults(func=cmd_schedule)

    scs.add_parser("recover", help="reclaim every expired lease").set_defaults(func=cmd_schedule)
    scs.add_parser("summary", help="job counts by state").set_defaults(func=cmd_schedule)

    sm = scs.add_parser("misfire", help="record and clear a missed scheduled moment")
    sm.add_argument("job")
    sm.set_defaults(func=cmd_schedule)

    scl = scs.add_parser("cancel", help="cancel a non-terminal job")
    scl.add_argument("job")
    scl.add_argument("--reason", default="")
    scl.set_defaults(func=cmd_schedule)

    sv = scs.add_parser("verify", help="verify the job log's hash chain")
    sv.add_argument("--require-signatures", action="store_true")
    sv.add_argument("--checkpoint")
    sv.set_defaults(func=cmd_schedule)

    scp = scs.add_parser("checkpoint", help="write a signed head checkpoint for the job log")
    scp.add_argument("--out", help="where to write the checkpoint (default: <dir>/<name>.checkpoint.json)")
    scp.set_defaults(func=cmd_schedule)

    tg = sub.add_parser("trigger",
                        help="production trigger monitoring: ingest, authenticate, dispatch")
    tg.add_argument("--dir", default="research/private/scheduler")
    tg.add_argument("--authz", help="authorization record JSON (the ONLY scope a trigger is judged against)")
    tg.add_argument("--lease-seconds", type=float, default=1800.0)
    tg.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    tg.add_argument("--max-per-window", type=int, default=20,
                    help="accepted deliveries allowed per rate-limit window")
    tg.add_argument("--window-seconds", type=int, default=60)
    tgs = tg.add_subparsers(dest="sub", required=True)

    tw = tgs.add_parser("webhook", help="ingest one signed webhook delivery")
    tw.add_argument("--body", help="file holding the raw body (default: stdin)")
    tw.add_argument("--headers", help="file holding the request headers as JSON")
    tw.set_defaults(func=cmd_trigger)

    tm = tgs.add_parser("manual", help="ingest an operator-initiated trigger")
    tm.add_argument("--payload", help="file holding the trigger payload (default: stdin)")
    tm.set_defaults(func=cmd_trigger)

    tr = tgs.add_parser("recurring", help="register or tick recurring triggers")
    tr.add_argument("--file", default="research/private/scheduler/recurring.json")
    tr.add_argument("--add", help="register a payload JSON as a new recurring trigger")
    tr.add_argument("--interval", type=int, default=3600, help="seconds between fires")
    tr.add_argument("--trigger-id")
    tr.set_defaults(func=cmd_trigger)

    tl = tgs.add_parser("list", help="list deliveries, optionally filtered by state")
    tl.add_argument("--state")
    tl.set_defaults(func=cmd_trigger)

    tsh = tgs.add_parser("show", help="show one delivery's record and provenance")
    tsh.add_argument("delivery")
    tsh.set_defaults(func=cmd_trigger)

    tsy = tgs.add_parser("sync", help="advance trigger states from their jobs' real outcomes")
    tsy.set_defaults(func=cmd_trigger)

    tv = tgs.add_parser("verify", help="verify the trigger ledger's hash chain")
    tv.add_argument("--require-signatures", action="store_true")
    tv.set_defaults(func=cmd_trigger)

    bo = sub.add_parser("bounty",
                        help="program-specific eligibility, severity and payout evaluation")
    bo.add_argument("--dir", default="research/private/bounty")
    bo.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    bos = bo.add_subparsers(dest="sub", required=True)

    bc = bos.add_parser("capture", help="record a policy snapshot with provenance")
    bc.add_argument("--program", required=True)
    bc.add_argument("--source-url", required=True)
    bc.add_argument("--retrieved-at", required=True)
    bc.add_argument("--text", required=True, help="file holding the retrieved policy text")
    bc.add_argument("--revision", default="")
    bc.add_argument("--out", required=True)
    bc.set_defaults(func=cmd_bounty)

    bvp = bos.add_parser("verify-policy", help="is a policy snapshot verified?")
    bvp.add_argument("--snapshot", required=True)
    bvp.set_defaults(func=cmd_bounty)

    be = bos.add_parser("evaluate", help="evaluate a finding against a program policy")
    be.add_argument("--policy", required=True)
    be.add_argument("--finding", required=True)
    be.add_argument("--reevaluate", action="store_true",
                    help="link this evaluation to the prior one under an older policy")
    be.set_defaults(func=cmd_bounty)

    bsh = bos.add_parser("show", help="show evaluations for a finding, or all")
    bsh.add_argument("--finding")
    bsh.set_defaults(func=cmd_bounty)

    bps = bos.add_parser("prepare-submission",
                         help="prepare an evidence-backed submission package (never submits)")
    bps.add_argument("--policy", required=True)
    bps.add_argument("--finding", required=True)
    bps.set_defaults(func=cmd_bounty)

    bg = bos.add_parser(
        "gate",
        help="run the mandatory official-policy gate (Gates A-D) on a candidate record",
    )
    bg.add_argument("--record", required=True,
                    help="CandidateRecord JSON (see blackheart.bounty.CandidateRecord)")
    bg.add_argument("--deployment-truth", default="",
                    help="runtime-bound deployment truth JSON; required when "
                         "deployment_verified is true")
    bg.add_argument("--require-submission-ready", action="store_true",
                    help="exit 1 unless the disposition is A (submission-ready)")
    bg.add_argument("--dedupe", action="store_true",
                    help="run the You.com duplicate check and fill duplicate_check")
    bg.add_argument("--assume-known", action="store_true",
                    help="with --dedupe, set known_or_fixed when a strong match is found")
    bg.add_argument("--cache", default="", help="dedupe cache directory")
    bg.add_argument("--no-cache", action="store_true", help="disable the dedupe cache")
    bg.add_argument("--ttl", type=int, default=86400, help="cache TTL in seconds")
    bg.add_argument("--no-fallback", dest="allow_fallback", action="store_false",
                    help="do not fall back to a keyless provider when the primary fails")
    bg.add_argument("--allow-fallback", dest="allow_fallback", action="store_true",
                    help=argparse.SUPPRESS)
    bg.set_defaults(allow_fallback=True)
    bg.add_argument("--known-issues", default="",
                    help="corpus JSON path or program name; screens the candidate "
                         "against the program's own documented known issues")
    bg.add_argument("--known-issues-root", default=DEFAULT_KNOWN_ROOT,
                    help="directory holding per-program corpora")
    bg.set_defaults(func=cmd_bounty)

    bv = bos.add_parser("verify", help="verify the evaluation ledger's hash chain")
    bv.add_argument("--require-signatures", action="store_true")
    bv.set_defaults(func=cmd_bounty)

    ing = sub.add_parser(
        "ingress",
        help="authenticated live HTTP ingress: a real listener in front of the "
             "trigger receiver and durable scheduler",
    )
    ing.add_argument("--dir", default="research/private/scheduler")
    ing.add_argument("--authz", help="authorization record JSON (re-read on every decision)")
    ing.add_argument("--host", default="127.0.0.1")
    ing.add_argument("--port", type=int, default=8787)
    ing.add_argument("--path", default="/trigger", help="the delivery path")
    ing.add_argument("--max-body-bytes", type=int, default=64 * 1024)
    ing.add_argument("--request-timeout", type=float, default=15.0)
    ing.add_argument("--lease-seconds", type=float, default=1800.0)
    ing.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    ing.add_argument("--max-per-window", type=int, default=20)
    ing.add_argument("--window-seconds", type=int, default=60)
    ing.add_argument("--allow-public-bind", action="store_true",
                     help="permit a non-loopback --host (TLS/proxy is then yours)")
    ings = ing.add_subparsers(dest="sub", required=True)
    ings.add_parser(
        "serve", help="bind and serve until interrupted (BLACKHEART_TRIGGER_SECRET required)"
    ).set_defaults(func=cmd_ingress)
    ings.add_parser("check", help="validate the ingress configuration without binding").set_defaults(func=cmd_ingress)

    nv = sub.add_parser("novelty", help="adjudicate a pre-submission novelty review")
    nv.add_argument("--file", required=True, help="novelty review JSON")
    nv.add_argument("--out")
    nv.add_argument("--store", help="append-only directory to persist the review")
    nv.add_argument("--search", action="store_true",
                    help="populate the public search from live providers "
                         "(You.com -> keyless fallbacks) before adjudicating; "
                         "requires YDC_API_KEY for the primary provider")
    nv.add_argument("--advisories", action="store_true",
                    help="also query the free GitHub Advisory database (needs no "
                         "paid key; understands package names and CVE ids only)")
    nv.set_defaults(func=cmd_novelty)

    ig = sub.add_parser("integrity", help="verify the hash chain of an append-only JSONL log")
    ig.add_argument("file", help="the JSONL log to verify")
    ig.add_argument("--key-path", help="HMAC key file (or set BLACKHEART_INTEGRITY_KEY)")
    ig.add_argument("--require-signatures", action="store_true",
                    help="fail if records are not signed with a key")
    ig.add_argument("--checkpoint", help="a checkpoint file to detect tail truncation")
    ig.set_defaults(func=cmd_integrity)

    md = sub.add_parser("models", help="multi-model research layer: providers, roles, routing")
    md.add_argument("--quota", help="JSONL file to persist provider usage counts")
    md.add_argument("--budget-tokens", type=int, default=None,
                    help="cap model tokens for this run (a wrap-up reserve is kept)")
    md.add_argument("--budget-turns", type=int, default=None,
                    help="cap model calls for this run (a wrap-up reserve is kept)")
    mds = md.add_subparsers(dest="sub", required=True)
    mds.add_parser("list", help="list providers and their verified free-tier notes").set_defaults(func=cmd_models)
    mds.add_parser("health", help="probe each configured provider (local engine always healthy)").set_defaults(func=cmd_models)
    mds.add_parser("benchmark", help="score the adversarial role on the historical cases").set_defaults(func=cmd_models)
    mr = mds.add_parser("route", help="show where a request of a given class would go")
    mr.add_argument("--data-class", default="PUBLIC",
                    choices=["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"])
    mr.add_argument("--role", default="")
    mr.set_defaults(func=cmd_models)
    mds.add_parser("usage", help="show advisory per-provider call/token counts").set_defaults(func=cmd_models)
    mrv = mds.add_parser(
        "reviewer",
        help="report whether an optional independent reviewer model is available "
             "(never required; falls back to a same-model review)",
    )
    mrv.add_argument(
        "--no-probe", action="store_true",
        help="report configured-but-unverified without a liveness probe "
             "(a present key is never reported as available on its own)",
    )
    mrv.add_argument(
        "--timeout", type=int, default=0, dest="probe_timeout",
        help="seconds a liveness probe may spend per provider (default: the "
             "provider's own budget, 30s); a slow provider is not a dead one",
    )
    mrv.set_defaults(func=cmd_models)

    ce = sub.add_parser(
        "coverage-engine",
        help="the Universal Vulnerability Coverage Engine: extensible class "
             "taxonomy, target-aware applicability, and multi-stage attack paths",
    )
    ces = ce.add_subparsers(dest="ce_sub", required=True)
    ces.add_parser("taxonomy", help="print the class universe and model coverage").set_defaults(func=cmd_coverage_engine)
    cea = ces.add_parser("assess", help="classify the taxonomy against a target profile")
    cea.add_argument("--target", default="target")
    cea.add_argument("--kind", default="unknown")
    cea.add_argument("--asset", action="append")
    cea.add_argument("--entry", action="append")
    cea.add_argument("--role", action="append")
    cea.add_argument("--dep", action="append")
    cea.add_argument("--notes", default="")
    cea.add_argument("--plan", action="store_true",
                     help="emit the coverage plan as JSON (priorities + attack paths)")
    cea.set_defaults(func=cmd_coverage_engine)

    env = sub.add_parser(
        "environment",
        help="environment-agnostic execution backends: capability matrix and routing",
    )
    envs = env.add_subparsers(dest="env_sub", required=True)
    for name, help_text in (
        ("list", "probe every built-in backend and print its capabilities"),
    ):
        envs.add_parser(name, help=help_text).set_defaults(func=cmd_environment)
    enr = envs.add_parser("route", help="show which backend would serve a probe")
    enr.add_argument("--target-type", required=True)
    enr.add_argument("--operation", required=True)
    enr.add_argument("--tool", default="",
                     help="require this tool to be confirmed by the backend (e.g. go)")
    enr.set_defaults(func=cmd_environment)
    for env_parser in (envs.choices["list"], enr):
        env_parser.add_argument("--compose", default="",
                                help="probe a local compose devnet from this file")
        env_parser.add_argument("--allow-exec", action="store_true",
                                help="allow `exec` into a declared compose service")
        env_parser.add_argument("--root", default="",
                                help="register a local-source backend at this path")
        env_parser.add_argument("--allow-host", action="append",
                                help="restrict the HTTP backend to this host (repeatable)")
        env_parser.add_argument("--model", default="",
                                help="register a sequence-model backend for this target")
        env_parser.add_argument("--rpc", default="",
                                help="register the fork-evm backend at this RPC")
        env_parser.add_argument("--block", type=int,
                                help="pin the fork-evm block")

    prog = sub.add_parser(
        "program",
        help="universal program intelligence: normalize a published policy with provenance",
    )
    progs = prog.add_subparsers(dest="prog_sub", required=True)
    progs.add_parser("requirement",
                     help="print the Gmail OAuth requirement and restricted-scope blocker").set_defaults(func=cmd_program)
    prn = progs.add_parser("normalize", help="normalize a policy file")
    prn.add_argument("--file", required=True)
    prn.add_argument("--program", default="")
    prn.add_argument("--source-url", default="")
    prn.add_argument("--version", default="")
    prn.add_argument("--html", action="store_true",
                     help="the file is raw HTML (a rendered policy page)")
    prn.set_defaults(func=cmd_program)
    prs = progs.add_parser("scope", help="extract and verify a policy's address scope")
    prs.add_argument("--file", required=True)
    prs.add_argument("--source-url", default="")
    prs.add_argument("--address", default="", help="check this address against the scope")
    prs.add_argument("--chain-id", type=int, default=None)
    prs.set_defaults(func=cmd_program)
    prr = progs.add_parser(
        "refresh", help="diff two policies and re-evaluate a candidate record")
    prr.add_argument("--old", required=True, help="the prior policy text")
    prr.add_argument("--new", required=True, help="the current policy text")
    prr.add_argument("--program", default="")
    prr.add_argument("--old-url", default="")
    prr.add_argument("--new-url", default="")
    prr.add_argument("--record", default="", help="candidate record JSON to re-evaluate")
    prr.add_argument("--known-issues", default="", help="known-issue corpus JSON")
    prr.add_argument("--out", default="", help="write the refresh report here")
    prr.add_argument("--write-record", default="",
                     help="write the updated candidate record here (old file untouched)")
    prr.set_defaults(func=cmd_program)

    mail = sub.add_parser(
        "mail",
        help="secure, read-only Gmail intelligence (read-only; manual-import fallback)",
    )
    mails = mail.add_subparsers(dest="mail_sub", required=True)
    mails.add_parser("status",
                     help="report the integration state and the restricted-scope blocker").set_defaults(func=cmd_mail)
    mimp = mails.add_parser("import", help="import a message via the zero-OAuth fallback")
    mimp.add_argument("--file", required=True)
    mimp.add_argument("--program", default="")
    mimp.add_argument("--json", action="store_true", help="parse a JSON message export")
    mimp.set_defaults(func=cmd_mail)
    mdraft = mails.add_parser("draft", help="save a local reply draft (never sent)")
    mdraft.add_argument("--to", required=True)
    mdraft.add_argument("--subject", required=True)
    mdraft.add_argument("--body", required=True)
    mdraft.add_argument("--opportunity", default="")
    mdraft.add_argument("--out", default=str(Path.home() / ".blackheart" / "mail" / "drafts.jsonl"))
    mdraft.set_defaults(func=cmd_mail)
    mdrafts = mails.add_parser("drafts", help="list local reply drafts")
    mdrafts.add_argument("--out", default=str(Path.home() / ".blackheart" / "mail" / "drafts.jsonl"))
    mdrafts.set_defaults(func=cmd_mail)

    dv = sub.add_parser("dvdf", help="run the local Damn Vulnerable DeFi training harness")
    dv.add_argument("challenge", help="test contract name, or 'build'")
    dv.add_argument("--invariant", action="store_true",
                    help="run as an invariant test (expected to FAIL = the finding)")
    dv.add_argument("--verbosity", type=int, default=3)
    dv.add_argument("--workdir", default="research/private/dvdf")
    dv.set_defaults(func=cmd_dvdf)

    # -- portable cloud execution (InstaBox) ---------------------------- #
    # The connection flags are accepted both before and after the subcommand
    # (`cloud --machine X doctor` and `cloud doctor --machine X`). They default
    # to SUPPRESS so the level that does not set them does not clobber the other.
    cloud_common = argparse.ArgumentParser(add_help=False)
    cloud_common.add_argument("--server", default=argparse.SUPPRESS,
                              help="InstaBox API base (default: api.instabox.sh)")
    cloud_common.add_argument("--machine", default=argparse.SUPPRESS,
                              help="machine id or name (default: the one running box)")
    cloud_common.add_argument("--workdir", default=argparse.SUPPRESS,
                              help="local engagement root (default: research/private/cloud)")

    cl = sub.add_parser(
        "cloud", parents=[cloud_common],
        help="run work on the persistent InstaBox cloud machine",
    )
    csub = cl.add_subparsers(dest="sub", required=True)

    cdoc = csub.add_parser(
        "doctor", parents=[cloud_common],
        help="end-to-end check: credential, auth, machine, remote run, artifact",
    )
    cdoc.add_argument("--json", action="store_true")
    cdoc.set_defaults(func=cmd_cloud_doctor)

    ccon = csub.add_parser("connect", parents=[cloud_common],
                           help="authenticate and confirm the machine is reachable")
    ccon.add_argument("--json", action="store_true")
    ccon.set_defaults(func=cmd_cloud_connect)

    cst = csub.add_parser("status", parents=[cloud_common],
                          help="machine health, resources and storage usage")
    cst.add_argument("--json", action="store_true")
    cst.set_defaults(func=cmd_cloud_status)

    cex = csub.add_parser("execute", parents=[cloud_common],
                          help="run a command on the machine in an engagement")
    cex.add_argument("--engagement", help="engagement id (default: generated, unique)")
    cex.add_argument("--timeout", type=int, default=120,
                     help="command timeout in seconds (API max 600)")
    cex.add_argument("--artifact", help="remote path to fetch after the command")
    cex.add_argument("--artifact-name", help="local filename for the fetched artifact")
    cex.add_argument("--json", action="store_true")
    cex.add_argument("command", nargs="*",
                     help="the command (one arg = a shell string; several = an argv)")
    cex.set_defaults(func=cmd_cloud_execute)

    car = csub.add_parser("artifacts", parents=[cloud_common],
                          help="list and verify retrieved artifacts")
    car.add_argument("--engagement", help="engagement id (default: all)")
    car.add_argument("--json", action="store_true")
    car.set_defaults(func=cmd_cloud_artifacts)

    # -- Chrome VRP research engagement --------------------------------- #
    chrome_common = argparse.ArgumentParser(add_help=False)
    chrome_common.add_argument("--binary", default=argparse.SUPPRESS,
                               help="Chromium/Chrome binary (default: autodetect)")
    chrome_common.add_argument("--workdir", default=argparse.SUPPRESS,
                               help="engagement root (default: research/private/chrome-vrp)")
    chrome_common.add_argument("--allow-host", action="append", default=argparse.SUPPRESS,
                               help="extra host the harness may navigate to (repeatable)")
    chrome_common.add_argument("--authorization-record", default=argparse.SUPPRESS,
                               help="AuthorizationRecord JSON authorizing non-loopback hosts")

    ch = sub.add_parser(
        "chrome", parents=[chrome_common],
        help="Chrome VRP engagement: boundary probes against a real Chromium",
    )
    chsub = ch.add_subparsers(dest="sub", required=True)

    chdoc = chsub.add_parser(
        "doctor", parents=[chrome_common],
        help="locate Chromium, run one probe, and trip the positive control",
    )
    chdoc.add_argument("--json", action="store_true")
    chdoc.set_defaults(func=cmd_chrome_doctor)

    chrun = chsub.add_parser(
        "run", parents=[chrome_common],
        help="run the Chrome VRP hypotheses; record evidence + ledger",
    )
    chrun.add_argument("--only", help="comma-separated hypothesis ids (e.g. H1,H2)")
    chrun.add_argument("--json", action="store_true")
    chrun.set_defaults(func=cmd_chrome_run)

    tsp = sub.add_parser(
        "testsparker",
        help="generate executable tests and run them (TestSparker adapters)",
    )
    tsp.add_argument("--adapter", default="dispatch", help="adapter name (default: dispatch)")
    tsp.add_argument("--seed", type=int, default=0)
    tsp.add_argument("--limit", type=int)
    tsp.add_argument("--known-answer", action="store_true",
                     help="use the adapter's ground-truth corpus")
    tsp.add_argument("--list", action="store_true", help="list registered adapters and exit")
    tsp.add_argument("--json", action="store_true")
    tsp.set_defaults(func=cmd_testsparker)

    ev = sub.add_parser(
        "continuous",
        help="continuous adversarial evaluation campaign (TestSparker adapters)",
    )
    ev.add_argument("--name", default="default")
    ev.add_argument("--adapter", action="append", dest="adapters",
                    help="adapter to include (repeatable; default: dispatch)")
    ev.add_argument("--seed", type=int, default=0)
    ev.add_argument("--limit", type=int)
    ev.add_argument("--known-answer", action="store_true",
                    help="use ground-truth cases so precision/recall are computable")
    ev.add_argument("--allow-live", action="store_true",
                    help="permit live-target adapters (authorization gate still applies)")
    ev.add_argument("--authz-record", help="authorization record JSON for a live target")
    ev.add_argument("--target", help="target asset name for a live adapter")
    ev.add_argument("--baseline", help="baseline JSON to compare against")
    ev.add_argument("--write-baseline", help="path to write a new baseline (only if accepted)")
    ev.add_argument("--evidence", default="research/private/evidence",
                    help="evidence store root for the campaign artefact")
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(func=cmd_continuous)

    sh = sub.add_parser("symbolic-harness",
                        help="render a forge-std-free Halmos harness from a JSON spec")
    sh.add_argument("--spec", required=True,
                    help="JSON harness spec: {contract_name, imports, target_decl, setup, checks}")
    sh.add_argument("--out", help="write the .t.sol here (default: stdout)")
    sh.set_defaults(func=cmd_symbolic_harness)

    dfz = sub.add_parser("differential-fuzz",
                         help="compare two registered targets and report snapshot divergences")
    dfz.add_argument("--reference", required=True, help="reference target name")
    dfz.add_argument("--candidate", required=True, help="candidate target name")
    dfz.add_argument("--runs", type=int, default=200)
    dfz.add_argument("--steps", type=int, default=12)
    dfz.add_argument("--seed", type=int, default=0)
    dfz.add_argument("--out", help="write the divergence report JSON here")
    dfz.set_defaults(func=cmd_differential_fuzz)

    pr = sub.add_parser("properties",
                        help="compile a property spec into invariants and a Foundry test")
    pr.add_argument("--spec", required=True, help="INI-like property spec file")
    pr.add_argument("--out", help="write the generated .t.sol here")
    pr.add_argument("--contract-name", default="GeneratedInvariants")
    pr.add_argument("--target-type", default="address")
    pr.add_argument("--target-ctor", default="")
    pr.set_defaults(func=cmd_properties)

    ti = sub.add_parser("threatintel",
                        help="ingest a public threat-intel feed into LEAD fixtures")
    ti.add_argument("--source", choices=["solodit", "immunefi", "defillama"], required=True)
    ti.add_argument("--input", help="local JSON feed file")
    ti.add_argument("--url", help="fetch the feed from this URL (needs --allow-network)")
    ti.add_argument("--allow-network", action="store_true")
    ti.add_argument("--out", help="write regression fixtures into this directory")
    ti.set_defaults(func=cmd_threatintel)

    sym = sub.add_parser("symbolic-evm",
                         help="bounded symbolic execution over runtime bytecode")
    sym.add_argument("code", help="hex runtime bytecode file")
    sym.add_argument("--input", action="append", default=[],
                     help="symbolic calldata word as name=lo..hi (repeatable)")
    sym.add_argument("--selector",
                     help="fix the 4-byte function selector in calldata word cd0 (hex)")
    sym.add_argument("--max-paths", type=int, default=64)
    sym.add_argument("--max-steps", type=int, default=2000)
    sym.add_argument("--limit", type=int, default=32, help="paths to print in detail")
    sym.add_argument("--wrap", action="store_true",
                     help="fork symbolic ADD/SUB/MUL on 256-bit overflow/underflow")
    sym.add_argument("--smt", action="store_true",
                     help="use the optional Z3 backend for path conditions")
    sym.add_argument("--poc-out", help="write a Foundry test from the first witness")
    sym.add_argument("--minimize", action="store_true",
                     help="shrink the witness calldata while it still reproduces")
    sym.add_argument("--property",
                     help="check a property: storage-unchanged:<slot>, "
                          "storage-equals:<slot>:<value>, no-revert, revert")
    sym.add_argument("--caller", help="fix the caller address (authorization oracle)")
    sym.add_argument("--seed-storage", action="append", default=[],
                     help="seed initial storage as slot=value (repeatable)")
    sym.add_argument("--reproduce", action="store_true",
                     help="replay a VIOLATED witness on the local EVM")
    sym.add_argument("--fork", action="store_true",
                     help="also cross-check the witness on anvil (UNAVAILABLE if absent)")
    sym.add_argument("--sweep", help="comma-separated selectors to check the property for")
    sym.set_defaults(func=cmd_symbolic_evm)

    lay = sub.add_parser("layout", help="extract or compare solc storage layouts")
    lays = lay.add_subparsers(dest="sub", required=True)
    ld = lays.add_parser("diff", help="diff two storageLayout JSON files")
    ld.add_argument("before", help="old storageLayout JSON")
    ld.add_argument("after", help="new storageLayout JSON")
    ld.set_defaults(func=cmd_layout_diff)
    le = lays.add_parser("extract",
                         help="extract storage layouts from build-info / solc JSON")
    le.add_argument("build_info", help="Foundry build-info or solc combined JSON")
    le.add_argument("--contract", help="contract name or source-qualified key")
    le.add_argument("-o", "--out", help="write the layout to this file")
    le.set_defaults(func=cmd_layout_extract)

    poc = sub.add_parser("poc", help="run a generated witness PoC under the gate")
    pocs = poc.add_subparsers(dest="sub", required=True)
    pr = pocs.add_parser("run", help="write and run one generated PoC")
    pr.add_argument("file", help="generated Solidity PoC")
    pr.add_argument("--compatibility", metavar="RECORD",
                    help="compatibility record JSON; without it the run is BLOCKED")
    pr.add_argument("--target-component", required=True,
                    help="component the record must bind to")
    pr.add_argument("--repository", required=True,
                    help="repository the record must bind to")
    pr.add_argument("--commit", default="")
    pr.add_argument("--test-name", default="",
                    help="test function (default: detect test_witness/test_divergence)")
    pr.add_argument("--timeout", type=int, default=600)
    pr.add_argument("--keep-dir", help="keep the generated Foundry project here")
    pr.set_defaults(func=cmd_poc_run)

    ed = sub.add_parser("evm-diff", help="differential fuzz two runtime bytecodes")
    ed.add_argument("vulnerable", help="hex runtime bytecode file")
    ed.add_argument("guarded", help="hex runtime bytecode file")
    ed.add_argument("--calldata", action="append", default=[],
                    help="hex calldata (repeatable)")
    ed.add_argument("--words", help="comma-separated integers, one ABI word each")
    ed.add_argument("--poc-out", help="write a Foundry test from the first divergence")
    ed.add_argument("--minimize", action="store_true",
                    help="shrink the divergent calldata while it still diverges")
    ed.set_defaults(func=cmd_evm_diff)

    ef = sub.add_parser("evm-fuzz", help="coverage-guided fuzzing of one runtime bytecode")
    ef.add_argument("code", help="hex runtime bytecode file")
    ef.add_argument("--seed-calldata", action="append", default=[],
                    help="initial calldata in hex (repeatable)")
    ef.add_argument("--iterations", type=int, default=500)
    ef.add_argument("--seed", type=int, default=0)
    ef.set_defaults(func=cmd_evm_fuzz)

    ee = sub.add_parser("evm-exec",
                        help="execute bytecode on anvil when available, else the local EVM")
    ee.add_argument("code", help="hex runtime bytecode file")
    ee.add_argument("--calldata", default="", help="hex calldata (default: empty)")
    ee.add_argument("--engine", choices=["auto", "anvil", "local", "revm"],
                    default="auto", help="execution engine (default: auto)")
    ee.add_argument("--address", default="0xC0DE")
    ee.add_argument("--caller", default="0xA11CE")
    ee.add_argument("--value", default="0")
    ee.add_argument("--json", action="store_true")
    ee.add_argument("--out")
    ee.set_defaults(func=cmd_evm_exec)

    vm = sub.add_parser("verified-model",
                        help="attest a deployment, model its source, certify it")
    vm.add_argument("chain_id", type=int)
    vm.add_argument("address")
    vm.add_argument("--runtime", help="deployed runtime bytecode hex file")
    vm.add_argument("--decompiled", help="decompiler text for a closed component")
    vm.add_argument("--name", default="Decompiled")
    vm.add_argument("--max-depth", type=int, default=4)
    vm.set_defaults(func=cmd_verified_model)

    ms = sub.add_parser(
        "mission",
        help="run the source pipeline and write mission.json + MISSION.md",
    )
    ms.add_argument("--source", required=True, help="local Solidity file or tree")
    ms.add_argument("--contract", default="")
    ms.add_argument("--compiler-ast", action="store_true", default=True,
                    help="compile locally and use solc's AST (default)")
    ms.add_argument("--scanner", dest="compiler_ast", action="store_false",
                    help="force the dependency-free lexer")
    ms.add_argument("--provision", action="store_true",
                    help="detect the stack and plan its verified toolchain before the run")
    ms.add_argument("--install-tools", action="store_true",
                    help="install the missing tools via their pinned installers "
                         "(a supply-chain action)")
    ms.add_argument("--policy-url", default="",
                    help="the official bounty policy URL or file; the text, its "
                         "retrieval time and content hash are read from it")
    ms.add_argument("--program", default="", help="program name for --policy-url")
    ms.add_argument("--project-root", default="",
                    help="project root for foundry.toml/remappings/libs")
    ms.add_argument("--depth", type=int, default=4)
    ms.add_argument("--protocol", dest="protocol", action="store_true", default=True,
                    help="compose the named target's link closure (default)")
    ms.add_argument("--no-protocol", dest="protocol", action="store_false",
                    help="model only the named contract, not its callees")
    ms.add_argument("--certify-budget", type=int, default=1_000_000,
                    dest="certify_budget",
                    help="bounded-exhaustive sequence cap (default 1,000,000)")
    ms.add_argument("--control-source", default="")
    ms.add_argument("--control-contract", default="")
    ms.add_argument("--in-scope", action="store_true")
    ms.add_argument("--authorized", action="store_true")
    ms.add_argument("--scope-reference", default="")
    ms.add_argument("--patch", action="store_true",
                    help="derive the minimal control the witness implies and prove it")
    ms.add_argument("--derive-control", action="store_true",
                    help="render a proven patch into the control the PoC runs "
                         "against, so the mission needs no guarded twin supplied")
    ms.add_argument("--no-auto-control", action="store_true",
                    help="do not look for a guarded twin in the target's own tree")
    ms.add_argument("--poc", dest="poc", action="store_true", default=True,
                    help="render and run a Foundry PoC for the witness (default)")
    ms.add_argument("--no-poc", dest="poc", action="store_false",
                    help="do not render a PoC; the reproduction stays model-level")
    ms.add_argument("--dataflow", action="store_true")
    ms.add_argument("--no-finding", action="store_true")
    ms.add_argument("--findings", default="research/private/findings")
    ms.add_argument("--evidence", default="research/private/evidence")
    ms.add_argument("--policy", default="",
                    help="official program policy (JSON): gate the witness and "
                         "stop at the bounty determination")
    ms.add_argument("--deployment", default="",
                    help="with --policy, a `deployment bind` record (JSON) that "
                         "establishes the affected deployment")
    ms.add_argument("--deployment-address", default="",
                    help="with --policy, run `deployment bind` automatically for "
                         "this address (needs --repository and --commit)")
    ms.add_argument("--deployment-chain", type=int, default=1)
    ms.add_argument("--deployment-rpc", default="")
    ms.add_argument("--deployment-source", default="",
                    help="with --deployment-address, bind this local Solidity "
                         "file/tree instead of an explorer-verified bundle "
                         "(defaults to --source when that is a tree)")
    ms.add_argument("--repository", default="",
                    help="with --deployment-address, the source repository")
    ms.add_argument("--commit", default="",
                    help="with --deployment-address, the commit the source was "
                         "verified against")
    ms.add_argument("--severity", default="",
                    help="with --policy, the severity you assess for the impact "
                         "(low|medium|high|critical); the program's own table "
                         "then decides whether it pays")
    ms.add_argument("--review", action="store_true",
                    help="run the independent adversarial review on the finding; "
                         "only a reviewer that answers VERDICT: CONFIRM, and only "
                         "when it is a distinct verified model, is recorded, and "
                         "only then can the gate reach PAYABLE")
    ms.add_argument("--reviewer-model", default="", dest="reviewer_model",
                    help="the primary model the reviewer must differ from")
    ms.add_argument("--no-review-probe", dest="review_probe", action="store_false",
                    default=True,
                    help="skip the reviewer liveness probe (a configured key is "
                         "then not verified, so the review stays SAME_MODEL)")
    ms.add_argument("--dedupe", action="store_true",
                    help="with --policy, run the live duplicate check first")
    ms.add_argument("--known-issues", default="",
                    help="with --policy, a known-issue corpus path or program name")
    ms.add_argument("--known-issues-root", default=DEFAULT_KNOWN_ROOT)
    ms.add_argument("--no-cache", action="store_true")
    ms.add_argument("--cache", default="")
    ms.add_argument("--ttl", type=int, default=86400)
    ms.add_argument("--no-fallback", dest="allow_fallback", action="store_false",
                    help="do not fall back to a keyless provider for the duplicate check")
    ms.add_argument("--allow-fallback", dest="allow_fallback", action="store_true",
                    help=argparse.SUPPRESS)
    ms.set_defaults(allow_fallback=True)
    ms.add_argument("--assume-known", action="store_true")
    ms.add_argument("--out", default="")
    ms.add_argument("--json", action="store_true")
    ms.set_defaults(func=cmd_mission)

    dr = sub.add_parser(
        "driver",
        help="one mission: authorization -> hunt -> adversary -> pipeline -> bounty gate",
    )
    dr.add_argument("--source", required=True, help="local source file or tree")
    dr.add_argument("--contract", default="")
    dr.add_argument("--policy", default="",
                    help="official program policy (JSON); its scope authorizes the "
                         "target and its table decides the payout")
    dr.add_argument("--policy-url", default="",
                    help="the official policy document (URL or file); its text, "
                         "retrieval time and hash become the program record")
    dr.add_argument("--program", default="", help="program name when no policy file")
    dr.add_argument("--authorized-by", default="", help="who authorized this mission")
    dr.add_argument("--scope", action="append", default=[],
                    help="an authorized path (repeatable); an empty scope refuses")
    dr.add_argument("--profile", default="",
                    choices=["", "opportunist", "organized", "state-grade"],
                    help="condition the search with an adversary profile")
    dr.add_argument("--depth", type=int, default=4)
    dr.add_argument("--protocol", dest="protocol", action="store_true", default=True,
                    help="model the target's link closure (default, as `mission` does)")
    dr.add_argument("--no-protocol", dest="protocol", action="store_false",
                    help="model only the named contract, not its callees")
    dr.add_argument("--max-sequences", type=int, default=200_000)
    dr.add_argument("--certify-budget", type=int, default=1_000_000,
                    help="the mission's bounded-exhaustive budget (default: "
                         "`mission`'s own, so the driver never under-reports)")
    dr.add_argument("--corpus-sequences", type=int, default=4000)
    dr.add_argument("--random-runs", type=int, default=400)
    dr.add_argument("--strategy", action="append", default=[],
                    help="restrict the hunt portfolio (repeatable)")
    dr.add_argument("--known-issues", default="",
                    help="the program's known-issue corpus: a JSON path or a program "
                         "name resolved under --known-issues-root (as `mission` does)")
    dr.add_argument("--known-issues-root", default=DEFAULT_KNOWN_ROOT,
                    help="where `preflight` writes a program's corpus")
    dr.add_argument("--dedupe", action="store_true")
    dr.add_argument("--severity", default="")
    dr.add_argument("--out", default="", help="driver.json path")
    dr.add_argument("--json", action="store_true")
    dr.set_defaults(func=cmd_driver)

    pl = sub.add_parser(
        "pipeline",
        help="close the loop: verified source -> model -> price -> verify -> finding",
    )
    pl.add_argument("--source", default="",
                    help="a local .sol file or tree; runs the source-only loop with "
                         "no attestation and no deployment claim")
    pl.add_argument("--contract", default="",
                    help="with --source, the contract to model (default: best surface); "
                         "with --protocol, the protocol name")
    pl.add_argument("--protocol", action="store_true",
                    help="with --source, compose every recovered contract into one "
                         "protocol target and infer caller->callee links")
    pl.add_argument("--no-infer-links", dest="protocol_infer_links",
                    action="store_false", default=True,
                    help="with --protocol, do not infer links from source calls")
    pl.add_argument("--ast", default="",
                    help="with --source, a solc source-unit AST or combined-json file "
                         "to build the surface from instead of the lexer")
    pl.add_argument("--compiler-ast", action="store_true", default=True,
                    help="with --source, compile locally and use solc's AST (default); "
                         "falls back to the lexer with the compiler's reason when "
                         "unavailable")
    pl.add_argument("--scanner", dest="compiler_ast", action="store_false",
                    help="with --source, force the dependency-free lexer instead of "
                         "compiling an AST")
    pl.add_argument("--compiler", default="",
                    help="with --compiler-ast, the compiler binary (forge, solc or a path)")
    pl.add_argument("--project-root", default="",
                    help="project root for foundry.toml/remappings/libs "
                         "(default: nearest manifest above the source)")
    pl.add_argument("--include-path", action="append", default=[],
                    help="with --compiler-ast, an import root (repeatable)")
    pl.add_argument("--remapping", action="append", default=[],
                    help="with --compiler-ast, a solc remapping PREFIX=TARGET (repeatable)")
    pl.add_argument("--control-source", default="",
                    help="with --source, a guarded source tree/file for the control")
    pl.add_argument("--control-contract", default="",
                    help="with --control-source, the guarded contract to use")
    pl.add_argument("--patch", action="store_true",
                    help="derive the minimal control a witness implies, and prove it")
    pl.add_argument("--derive-control", action="store_true",
                    help="render a proven patch into a control tree and run the PoC "
                         "against it, so no guarded twin has to be supplied")
    pl.add_argument("--no-auto-control", action="store_true",
                    help="do not look for a guarded twin in the target's own tree; "
                         "supply --control-source instead")
    pl.add_argument("--chain-id", type=int, default=None)
    pl.add_argument("--address", default="")
    pl.add_argument("--control-address", default="",
                    help="guarded twin deployment; without it a finding stays "
                         "STRONGLY_SUPPORTED, never CONFIRMED")
    pl.add_argument("--max-depth", type=int, default=4,
                    help="bounded-exhaustive certifier depth over the source model")
    pl.add_argument("--certify-budget", type=int, default=200_000,
                    dest="certify_budget",
                    help="bounded-exhaustive sequence cap; raise it if a deeper "
                         "bound truncates (default 200,000)")
    pl.add_argument("--time-budget", type=float, default=0.0,
                    help="wall-clock seconds for the source run; on expiry it stops "
                         "between contracts and reports INCOMPLETE (0 = no budget)")
    pl.add_argument("--plan", action="store_true",
                    help="escalate a bounded negative to failure-directed planning: "
                         "plan backwards from each refused guard instead of "
                         "enumerating forwards (reaches a deep ordered lifecycle)")
    pl.add_argument("--plan-depth", type=int, default=6,
                    help="how far back the planner chains operations (default 6)")
    pl.add_argument("--plan-attempts", type=int, default=20_000,
                    help="attempt cap for the planner (default 20,000)")
    pl.add_argument("--plan-budget", type=float, default=0.0,
                    help="wall-clock seconds for the planner (0 = no budget)")
    pl.add_argument("--plan-goal", action="append", default=[], dest="plan_goals",
                    help="the operation the plan ends on (repeatable; default: every "
                         "modelled operation)")
    pl.add_argument("--profile", default="", choices=[""] + sorted(_ADVERSARY_PROFILES),
                    help="condition the certifier with an adversary profile "
                         "(derives the depth and the one-transaction actor filter)")
    pl.add_argument("--actor", default="",
                    help="the actor the profile represents (default: auto-detect)")
    pl.add_argument("--engines", default="",
                    help="with --source, run external engines (Echidna/Medusa/Halmos) "
                         "as a gated lead stage (comma-separated)")
    pl.add_argument("--engine-timeout", type=float, default=0.0,
                    help="per-engine wall-clock budget in seconds")
    pl.add_argument("--engines-workdir", default="",
                    help="scratch workspace for external engine runs")
    pl.add_argument("--generate-harness", action="store_true",
                    help="with --engines, generate an Echidna/Medusa property harness "
                         "from the recovered surface and run the engine against it")
    pl.add_argument("--harness-contract", default="",
                    help="contract to model (default: first supported surface)")
    pl.add_argument("--harness-asset", default="",
                    help="asset contract for an ERC4626-shaped target")
    pl.add_argument("--harness-template", default="",
                    help="auto or a template name (see docs/HARNESS.md)")
    pl.add_argument("--harness-control", default="",
                    help="control contract for a differential template")
    pl.add_argument("--harness-oracle", default="",
                    help="target oracle for the oracle-manipulation template")
    pl.add_argument("--harness-control-oracle", default="",
                    help="control oracle for the oracle-manipulation template")
    pl.add_argument("--require-belief", action="store_true",
                    help="falsify the target's claims first and refuse to run if any "
                         "claim was never actually tested (status UNFALSIFIED)")
    pl.add_argument("--repository", default="",
                    help="identity the compatibility record is bound to "
                         "(default: sourcify:<chain>:<address>)")
    pl.add_argument("--commit", default="",
                    help="identity the compatibility record is bound to "
                         "(default: the verified source fingerprint)")
    pl.add_argument("--findings", default="research/private/findings")
    pl.add_argument("--evidence", default="research/private/evidence")
    pl.add_argument("--reports", default="research/private/reports")
    pl.add_argument("--no-finding", action="store_true",
                    help="run the loop but do not write a findings record")
    pl.add_argument("--report", action="store_true", help="also render a Markdown report")
    pl.add_argument("--reviewer", default="deterministic-verifier")
    pl.add_argument("--in-scope", action="store_true",
                    help="the target asset is within an authorized program scope")
    pl.add_argument("--authorized", action="store_true",
                    help="active testing was authorized by the scope gate")
    pl.add_argument("--scope-reference", default="")
    pl.add_argument("--fork-repro", default="",
                    help="with --source, run a declarative reproduction spec on a "
                         "fork as evidence (recorded, never a verdict)")
    pl.add_argument("--fork-repro-rpc", default="",
                    help="RPC for --fork-repro (default: $BLACKHEART_ETH_RPC)")
    pl.add_argument("--fork-repro-block", type=int, default=None)
    pl.add_argument("--compatibility", metavar="RECORD",
                    help="language-aware compatibility record (JSON) bound to this target")
    pl.add_argument("--json", action="store_true")
    pl.add_argument("--out")
    pl.add_argument("--sarif", default="",
                    help="export the findings repository as SARIF 2.1.0")
    pl.add_argument("--baseline", default="",
                    help="compare the findings repository against a baseline JSON")
    pl.add_argument("--write-baseline", default="",
                    help="write the current findings repository as a baseline JSON")
    pl.add_argument("--fail-on-new", action="store_true",
                    help="with --baseline, exit 1 when the diff contains a new finding")
    pl.add_argument("--rpc", default="", help="RPC endpoint; fetch the deployed runtime and bind the source to it")
    pl.add_argument("--block", type=int, default=None)
    # A source witness is a lead until it runs. The PoC is attempted by default
    # (a missing forge is BLOCKED, never a silent skip); --no-poc keeps the
    # model-level result for a fast run.
    pl.add_argument("--poc", dest="poc", action="store_true", default=True,
                    help="render and run a source-level Foundry PoC (default)")
    pl.add_argument("--no-poc", dest="poc", action="store_false",
                    help="skip the Foundry PoC and keep the model-level result")
    pl.add_argument("--require-independent-engine", action="store_true",
                    help="refuse INDEPENDENTLY_VERIFIED unless a distinct engine "
                         "(a passing Foundry PoC or an explicitly recorded verifier) "
                         "re-ran the witness")
    pl.add_argument("--constructor-args", default="",
                    help="JSON list of source PoC constructor arguments")
    pl.add_argument("--proxy", action="store_true",
                    help="deploy the source PoC behind a minimal delegatecall proxy")
    pl.add_argument("--mutation-audit", action="store_true", help="mutation-test the invariant set")
    pl.add_argument("--mutation-class", action="append", default=[],
                    help="class-specific mutation family (repeatable)")
    pl.add_argument("--dataflow", action="store_true",
                    help="with --source, add SSA-lite whole-program taint leads")
    pl.add_argument("--manipulation", action="store_true",
                    help="with --source, add manipulation-ideation leads "
                         "(how the protocol can be made to release value)")
    pl.add_argument("--flash", action="store_true",
                    help="with --source, fund the actor with unlimited temporary "
                         "capital repaid in the same bundle and search its own "
                         "atomic bundles (the capital-gated class)")
    pl.add_argument("--financial", action="store_true",
                    help="with --source, add financial-model leads (an asset valued "
                         "two ways, a mechanism that moves the price it settles at) "
                         "and name the numbers `financial stress` needs")
    pl.add_argument("--unnamed", action="store_true",
                    help="with --source, add relation leads (a property the "
                         "target's own state algebra breaks that no declared "
                         "invariant covers); a lead, never a finding")
    pl.add_argument("--unnamed-execute", dest="unnamed_execute",
                    action="store_true",
                    help="with --source --unnamed, replay each broken relation "
                         "on the real source and the --control-source twin; "
                         "BOUND only when the twin rejects the same sequence")
    pl.add_argument("--scan-leads", dest="scan_leads", action="store_true", default=True,
                    help="with --source, run the scanner's lead rules and carry them "
                         "into the result (default)")
    pl.add_argument("--no-scan-leads", dest="scan_leads", action="store_false",
                    help="with --source, skip the scanner lead stage")
    pl.add_argument("--provision", action="store_true",
                    help="with --source, detect the stack and plan its verified toolchain "
                         "before the run")
    pl.add_argument("--install-tools", action="store_true",
                    help="with --source --provision, install the missing tools via their "
                         "pinned installers (a supply-chain action)")
    pl.add_argument("--auto-install", dest="auto_install", action="store_true",
                    default=None,
                    help="install what the detected stack needs automatically "
                         "(default: on; BLACKHEART_AUTO_INSTALL=off disables it)")
    pl.add_argument("--no-auto-install", dest="auto_install", action="store_false",
                    help="never install a missing tool; name it as a gap instead")
    pl.add_argument("--model-gaps", action="store_true",
                    help="with --source, record the model-depth backlog (unmodelled "
                         "statements ranked by the bug classes they blind)")
    pl.add_argument("--math", action="store_true",
                    help="with --source, run the exact-rational differential over "
                         "conversion-shaped functions (a rounding-direction witness "
                         "is a lead, never a verdict)")
    pl.add_argument("--math-budget", type=int, default=4_000, dest="math_budget",
                    help="inputs the differential sweeps per function (default 4,000)")
    pl.add_argument("--allow-unscanned", action="append", default=[],
                    metavar="LANG",
                    help="with --source, record an explicit partial-coverage exception "
                         "for LANG (repeatable)")
    pl.set_defaults(func=cmd_pipeline)

    da = sub.add_parser(
        "delta-audit",
        help="attack the change: model -> certify -> value over a git delta or fresh tree",
    )
    da.add_argument("--source", required=True, help="a local source tree or file")
    da.add_argument("--since", default="",
                    help="git ref of the last audited state; the changed files/functions "
                         "are the delta surface (default: cold audit of the whole tree)")
    da.add_argument("--require-delta", action="store_true",
                    help="refuse a cold whole-tree run; require a real git delta "
                         "(exit 2 if there is no --since ref or nothing changed)")
    da.add_argument("--scope", default="auto", choices=["auto", "delta", "full"],
                    help="auto: targeted pass on the changed contract(s), full model "
                         "as fallback; full: whole model only")
    da.add_argument("--contract", default="", help="a single root contract")
    da.add_argument("--protocol", action="store_true",
                    help="compose every recovered contract into one protocol target")
    da.add_argument("--control-source", default="", help="the guarded twin tree")
    da.add_argument("--control-contract", default="", help="the guarded twin contract")
    da.add_argument("--depth", type=int, default=4,
                    help="bounded-exhaustive certifier depth over the source model")
    da.add_argument("--profile", default="", choices=[""] + sorted(_ADVERSARY_PROFILES),
                    help="condition the certifier with an adversary profile")
    da.add_argument("--actor", default="", help="the actor the profile represents")
    da.add_argument("--time-budget", type=float, default=0.0,
                    help="wall-clock seconds for the source run (0 = no budget)")
    da.add_argument("--allow-unscanned", action="append", default=[], metavar="LANG",
                    help="record an explicit partial-coverage exception for LANG "
                         "(repeatable); the language-coverage gate otherwise blocks "
                         "a tree with an unscanned production file")
    da.add_argument("--out", default="", help="write the result JSON here")
    da.add_argument("--json", action="store_true")
    da.set_defaults(func=cmd_delta_audit)

    bm = sub.add_parser(
        "benchmark",
        help="measured recall over a manifest of historical and training cases",
    )
    bm.add_argument("action", choices=("list", "fetch", "run", "model"),
                    help="list the cases, materialise their pinned sources, run them, "
                         "or score the modelled historical classes")
    bm.add_argument("--root", default="benchmarks/historical",
                    help="benchmark directory holding manifest.json (default: benchmarks/historical)")
    bm.add_argument("--manifest", default="",
                    help="explicit manifest path (default: <root>/manifest.json)")
    bm.add_argument("--only", default="", help="comma-separated case ids")
    bm.add_argument("--kind", default="", choices=("", "historical", "training"),
                    help="restrict to one kind of case")
    bm.add_argument("--max-depth", type=int, default=4,
                    help="certifier depth for the model-level scorecard (default: 4)")
    bm.add_argument("--out", default="", help="scorecard path (.json; a .md is written beside it)")
    bm.add_argument("--title", default="Historical recall")
    bm.add_argument("--json", action="store_true", help="print the scorecard as JSON")
    bm.add_argument("--baseline", default="",
                    help="prior scorecard JSON; report any witness that disappeared")
    bm.add_argument("--fail-on-regression", action="store_true",
                    help="exit 1 when a prior HIT is no longer reported")
    bm.set_defaults(func=cmd_benchmark)

    cl = sub.add_parser(
        "closure",
        help="the closure surface: protocol, control, bytecode, mutation, plan, corpus, review, poc, market",
    )
    csub = cl.add_subparsers(dest="closure_cmd", required=True)

    cvc = csub.add_parser(
        "coverage",
        help="model-coverage ledger: what the executable model covers and what it does not",
    )
    cvc.add_argument("--source", required=True, help="source directory or one .sol file")
    cvc.add_argument("--contract", default="", help="restrict to one contract")
    cvc.add_argument("--out")
    cvc.set_defaults(func=cmd_closure)

    cp = csub.add_parser("protocol", help="compose several contracts into one target")
    cp.add_argument("--source", required=True, help="source directory or one .sol file")
    cp.add_argument("--link", action="append", default=[],
                    help="CALLER.OP=CALLEE.OP (repeatable)")
    cp.add_argument("--link-param", action="append", default=[],
                    help="CALLER.OP=CALLEE.OP:caller_param=callee_param "
                         "(repeatable; comma-separate multiple pairs)")
    cp.add_argument("--link-return", action="append", default=[],
                    help="CALLER.OP=CALLEE.OP:caller_field=callee_field "
                         "(repeatable; comma-separate multiple pairs)")
    cp.add_argument("--name", default="protocol")
    cp.add_argument("--infer", action="store_true",
                    help="infer cross-contract links from source, resolving only uniquely")
    cp.add_argument("--compiler-callgraph", action="store_true",
                    help="use Slither's compiler call graph instead of source regex")
    cp.add_argument("--certify", action="store_true")
    cp.add_argument("--max-depth", type=int, default=2)
    cp.add_argument("--out")
    cp.set_defaults(func=cmd_closure)

    cc = csub.add_parser("control", help="compare a witness against a fetched/patched control")
    cc.add_argument("--target-source", required=True)
    cc.add_argument("--control-source", default="")
    cc.add_argument("--repo", default="", help="repository URL for automatic control discovery")
    cc.add_argument("--vulnerable-commit", default="")
    cc.add_argument("--path", action="append", default=[],
                    help="source path touched by the fix (repeatable)")
    cc.add_argument("--control-dest", default="research/private/controls")
    cc.add_argument("--depth", type=int, default=200)
    cc.add_argument("--contract", default="")
    cc.add_argument("--steps", required=True, help="JSON list of witness steps")
    cc.add_argument("--compatibility", default="")
    cc.add_argument("--repository", default="")
    cc.add_argument("--commit", default="")
    cc.add_argument("--out")
    cc.set_defaults(func=cmd_closure)

    cb = csub.add_parser("bytecode", help="replay a symbolic witness on runtime bytecode")
    cb.add_argument("--runtime", required=True, help="file containing hex runtime code")
    cb.add_argument("--witness", required=True, help="JSON witness")
    cb.add_argument("--expect-revert", action="store_true", default=None)
    cb.add_argument("--storage", action="append", default=[],
                    help="slot=value (repeatable)")
    cb.add_argument("--out")
    cb.set_defaults(func=cmd_closure)

    cm = csub.add_parser("mutate", help="audit invariant strength by mutation")
    cm.add_argument("--source", required=True)
    cm.add_argument("--contract", default="")
    cm.add_argument("--class", action="append", dest="mutation_class", default=[],
                    help="class-specific mutation family (repeatable)")
    cm.add_argument("--max-depth", type=int, default=2)
    cm.add_argument("--out")
    cm.set_defaults(func=cmd_closure)

    cplan = csub.add_parser("plan", help="filter objectives through a program policy")
    cplan.add_argument("--policy", required=True, help="policy text file")
    cplan.add_argument("--program", required=True)
    cplan.add_argument("--source-url", default="")
    cplan.add_argument("--profile", required=True, help="JSON TargetProfile")
    cplan.add_argument("--out")
    cplan.set_defaults(func=cmd_closure)

    ccor = csub.add_parser("corpus", help="durable deduplicated research corpus")
    ccor.add_argument("--path", required=True)
    ccor.add_argument("--add", help="JSON input payload to add")
    ccor.add_argument("--verdict", default="")
    ccor.add_argument("--result", help="JSON result payload")
    ccor.add_argument("--verify", action="store_true")
    ccor.add_argument("--invalidate", help="JSON input payload to invalidate")
    ccor.add_argument("--reason", default="")
    ccor.add_argument("--pending", help="JSON list of inputs; print the unseen subset")
    ccor.add_argument("--export-shard", default="")
    ccor.add_argument("--merge-shard", default="")
    ccor.add_argument("--queue", default="", help="lease-queue path (default: <path>.queue)")
    ccor.add_argument("--worker", default="")
    ccor.add_argument("--keys", default="", help="JSON list of keys for queue operations")
    ccor.add_argument("--limit", type=int, default=1)
    ccor.add_argument("--ttl", type=float, default=300.0)
    ccor.add_argument("--epoch", type=int, default=0)
    ccor.add_argument("--queue-claim", action="store_true")
    ccor.add_argument("--queue-complete", default="")
    ccor.add_argument("--queue-fail", default="")
    ccor.add_argument("--queue-recover", action="store_true")
    ccor.add_argument("--error", default="")
    ccor.add_argument("--out")
    ccor.set_defaults(func=cmd_closure)

    crev = csub.add_parser("review", help="use a verified independent reviewer model")
    crev.add_argument("--prompt", required=True, help="prompt file")
    crev.add_argument("--primary", default="")
    crev.add_argument("--no-probe", action="store_true")
    crev.add_argument("--timeout", type=int, default=0, dest="probe_timeout",
                      help="seconds a reviewer liveness probe may spend per provider")
    crev.add_argument("--budget-tokens", type=int, default=None,
                      help="cap model tokens for this run (a wrap-up reserve is kept)")
    crev.add_argument("--budget-turns", type=int, default=None,
                      help="cap model calls for this run (a wrap-up reserve is kept)")
    crev.add_argument("--out")
    crev.set_defaults(func=cmd_closure)

    cpoc = csub.add_parser("poc", help="render and run a source-level Foundry PoC")
    cpoc.add_argument("--source", required=True)
    cpoc.add_argument("--contract", default="")
    cpoc.add_argument("--steps", required=True, help="JSON list of witness steps")
    cpoc.add_argument("--invariant", required=True)
    cpoc.add_argument("--compatibility", default="")
    cpoc.add_argument("--repository", default="")
    cpoc.add_argument("--commit", default="")
    cpoc.add_argument("--constructor-args", default="", help="JSON list")
    cpoc.add_argument("--deployed-address", default="", help="target an existing address on a fork")
    cpoc.add_argument("--proxy", action="store_true")
    cpoc.add_argument("--helper", action="append", default=[],
                      help="NAME=JSON_ARGS helper deployment (repeatable)")
    cpoc.add_argument("--fork-url", default="")
    cpoc.add_argument("--fork-block", type=int, default=None)
    cpoc.add_argument("--out")
    cpoc.set_defaults(func=cmd_closure)

    ctr = csub.add_parser("truth", help="join chain facts, proxy and verified source")
    ctr.add_argument("--address", required=True)
    ctr.add_argument("--no-bind-runtime", action="store_true",
                     help="skip recompiling the verified source against the runtime")
    ctr.add_argument("--rpc", default="")
    ctr.add_argument("--block", type=int, default=None)
    ctr.add_argument("--out")
    ctr.set_defaults(func=cmd_closure)

    ceq = csub.add_parser("equivalence", help="check source ABI/runtime against a deployment")
    ceq.add_argument("--source", required=True)
    ceq.add_argument("--runtime", required=True, help="file containing hex runtime code")
    ceq.add_argument("--compiler", default="")
    ceq.add_argument("--abi", default="", help="expected ABI JSON file")
    ceq.add_argument("--storage-layout", default="",
                     help="expected solc storage-layout JSON file")
    ceq.add_argument("--ast", default="", help="expected solc AST JSON file")
    ceq.add_argument("--constructor-args", default="", dest="constructor_args",
                     help="hex constructor arguments, so an immutable can be reproduced")
    ceq.add_argument("--out")
    ceq.set_defaults(func=cmd_closure)

    cdp = csub.add_parser("deploy-plan", help="plan a target/helper/proxy deployment")
    cdp.add_argument("--source", required=True)
    cdp.add_argument("--contract", default="")
    cdp.add_argument("--constructor-args", default="", help="JSON list")
    cdp.add_argument("--proxy", action="store_true")
    cdp.add_argument("--helper", action="append", default=[],
                     help="NAME=JSON_ARGS helper deployment (repeatable)")
    cdp.add_argument("--out")
    cdp.set_defaults(func=cmd_closure)

    csr = csub.add_parser(
        "certify",
        help="directed certification of a composed source model (value-moving paths first)")
    csr.add_argument("--source", required=True)
    csr.add_argument("--contract", default="", help="target contract (default: all)")
    csr.add_argument("--asset", default="", help="asset/token contract to compose")
    csr.add_argument("--invariant", default="", help="only this invariant id")
    csr.add_argument("--depth", type=int, default=4)
    csr.add_argument("--max-states", type=int, default=200000)
    csr.add_argument("--beam", type=int, default=500)
    csr.add_argument("--param-sets", type=int, default=32)
    csr.add_argument("--out")
    csr.set_defaults(func=cmd_closure)

    cf = csub.add_parser("foundry", help="run a caller-supplied Foundry test against source")
    cf.add_argument("--source", required=True)
    cf.add_argument("--test", default="", help="Foundry test source file (or use --auto)")
    cf.add_argument("--test-name", default="test_witness")
    cf.add_argument("--target-component", default="")
    cf.add_argument("--compatibility", default="")
    cf.add_argument("--repository", default="")
    cf.add_argument("--commit", default="")
    cf.add_argument("--fork-url", default="")
    cf.add_argument("--fork-block", type=int, default=None)
    cf.add_argument("--auto", action="store_true",
                    help="generate the test from --contract/--steps/--invariant")
    cf.add_argument("--generate-invariant", action="store_true",
                    help="generate and run a real Foundry invariant test from source")
    cf.add_argument("--asset", default="", help="asset contract for --generate-invariant")
    cf.add_argument("--invariant-template", default="",
                    help="generated invariant: erc4626:nonzero-shares, "
                         "authorization:owner-unchanged, or auto (default)")
    cf.add_argument("--invariant-body", default="",
                    help="generated invariant: a Solidity property for the handler test")
    cf.add_argument("--invariant-name", default="",
                    help="generated invariant function name (default invariant_generated)")
    cf.add_argument("--timeout", type=int, default=600)
    cf.add_argument("--contract", default="")
    cf.add_argument("--steps", default="[]", help="JSON witness steps for --auto")
    cf.add_argument("--invariant", default="")
    cf.add_argument("--constructor-args", default="", help="JSON list")
    cf.add_argument("--proxy", action="store_true")
    cf.add_argument("--deployed-address", default="")
    cf.add_argument("--helper", action="append", default=[])
    cf.add_argument("--out")
    cf.set_defaults(func=cmd_closure)

    csc = csub.add_parser("scenario", help="run a declarative multi-call fork scenario")
    csc.add_argument("--scenario", required=True, help="JSON scenario file")
    csc.add_argument("--rpc", default="")
    csc.add_argument("--block", type=int, default=None)
    csc.add_argument("--compatibility", default="")
    csc.add_argument("--target-component", default="")
    csc.add_argument("--repository", default="")
    csc.add_argument("--commit", default="")
    csc.add_argument("--timeout", type=int, default=600)
    csc.add_argument("--out")
    csc.set_defaults(func=cmd_closure)

    cmk = csub.add_parser("market", help="sandwich / AMM / order-book / lending economics")
    cmk.add_argument("--model",
                     choices=["cp", "v3", "v3-multi", "orderbook", "lending",
                              "bundle", "orderflow", "live", "live-v3"],
                     default="cp")
    cmk.add_argument("--pool-in", type=int, default=0)
    cmk.add_argument("--pool-out", type=int, default=0)
    cmk.add_argument("--fee-bps", type=int, default=30)
    cmk.add_argument("--sqrt-price", type=int, default=0, help="V3: sqrtPriceX96")
    cmk.add_argument("--liquidity", type=int, default=0, help="V3: L")
    cmk.add_argument("--fee-pips", type=int, default=3000, help="V3: fee in pips")
    cmk.add_argument("--sqrt-lower", type=int, default=0, help="V3: lower sqrtPriceX96")
    cmk.add_argument("--sqrt-upper", type=int, default=0, help="V3: upper sqrtPriceX96")
    cmk.add_argument("--range", action="append", default=[],
                     help="v3-multi: LOWER:UPPER:LIQUIDITY (repeatable)")
    cmk.add_argument("--direction", choices=["token0->token1", "token1->token0"],
                     default="token0->token1", help="V3 swap direction")
    cmk.add_argument("--victim", type=int, default=0)
    cmk.add_argument("--attacker", type=int, default=0)
    cmk.add_argument("--asks", default="", help="JSON [[price,size],...]")
    cmk.add_argument("--bids", default="", help="JSON [[price,size],...]")
    cmk.add_argument("--total-supply", type=int, default=0)
    cmk.add_argument("--total-borrow", type=int, default=0)
    cmk.add_argument("--base-rate-bps", type=int, default=0)
    cmk.add_argument("--slope-bps", type=int, default=8000)
    cmk.add_argument("--gross", type=int, default=0)
    cmk.add_argument("--gas", type=int, default=0)
    cmk.add_argument("--priority-fee", type=int, default=0)
    cmk.add_argument("--bribe", type=int, default=0)
    cmk.add_argument("--inclusion-bps", type=int, default=10000)
    cmk.add_argument("--rpc", default="", help="live model: JSON-RPC endpoint")
    cmk.add_argument("--pair", action="append", default=[],
                     help="live/live-v3: ADDRESS[:FEE_BPS[:LABEL]] for live; "
                          "ADDRESS[:LABEL] for live-v3 (repeatable)")
    cmk.add_argument("--max-words", type=int, default=16,
                     help="live-v3: bitmap words scanned on each side (default 16)")
    cmk.add_argument("--optimize", action="store_true",
                     help="live-v3: search attacker sizes for maximum profit "
                          "(needs --victim; ignores --attacker)")
    cmk.add_argument("--failed-tx-cost", type=int, default=0,
                     help="bundle/live-v3: cost paid when not included "
                          "(wei for bundle, profit-token units for live-v3)")
    cmk.add_argument("--capital-cost", type=int, default=0,
                     help="bundle/live-v3: capital cost paid in every state")
    cmk.add_argument("--competitor-bid", type=int, default=0,
                     help="bundle/live-v3: highest competing bid; above our "
                          "bribe it makes inclusion zero")
    cmk.add_argument("--competitor-count", type=int, default=0,
                     help="bundle/orderflow: number of competing searchers")
    cmk.add_argument("--competitor-bids", default="",
                     help="orderflow: JSON list of competitor bids in wei")
    cmk.add_argument("--gas-units", type=int, default=0,
                     help="live-v3: gas units for the sandwich (0 = unpriced)")
    cmk.add_argument("--gas-price-wei", type=int, default=0,
                     help="live-v3: gas price in native wei")
    cmk.add_argument("--bribe-bps", type=int, default=0,
                     help="live-v3: builder bribe as bps of successful gross")
    cmk.add_argument("--gas-cost", type=int, default=None,
                     help="live-v3: gas cost already in profit-token units")
    cmk.add_argument("--native-price", default="",
                     help="live-v3: profit-token units per 1 native unit; needed "
                          "unless the profit token is WETH")
    cmk.add_argument("--fork-validate", action="store_true",
                     help="live-v3: execute the candidate on a pinned Foundry fork")
    cmk.add_argument("--router", default="",
                     help="fork validation: Uniswap V3 SwapRouter address")
    cmk.add_argument("--balance-slot", type=int, default=None,
                     help="fork validation: input-token balanceOf mapping slot "
                          "(WETH9 is detected as 3)")
    cmk.add_argument("--fork-tolerance-bps", type=int, default=100,
                     help="fork validation: allowed model/fork divergence in bps")
    cmk.add_argument("--block", type=int, default=None)
    cmk.add_argument("--out")
    cmk.set_defaults(func=cmd_closure)

    csp = sub.add_parser("cosmos", help="Cosmos SDK reference model and message surface")
    csp_sub = csp.add_subparsers(dest="cosmos_command", required=True)
    csp_model = csp_sub.add_parser("model", help="print the reference operations and invariants")
    csp_model.add_argument("--json", action="store_true")
    csp_model.set_defaults(func=cmd_cosmos)
    csp_go = csp_sub.add_parser("from-go", help="recover MsgServer handlers from Go source")
    csp_go.add_argument("path")
    csp_go.add_argument("--json", action="store_true")
    csp_go.set_defaults(func=cmd_cosmos)
    csp_cert = csp_sub.add_parser("certify", help="bounded-exhaustive certification of the reference model")
    csp_cert.add_argument("--vulnerable", action="store_true",
                          help="run the deliberate double-credit twin")
    csp_cert.add_argument("--depth", type=int, default=3)
    csp_cert.add_argument("--max-sequences", type=int, default=50_000)
    csp_cert.add_argument("--expect", choices=["any", "vulnerable", "guarded"], default="guarded")
    csp_cert.add_argument("--json", action="store_true")
    csp_cert.set_defaults(func=cmd_cosmos)

    pal = sub.add_parser(
        "pallet", help="synthesise a Substrate pallet's balance accounting and certify it")
    pal_sub = pal.add_subparsers(dest="pallet_command", required=True)
    pal_synth = pal_sub.add_parser("synth", help="recover the modelled dispatchables")
    pal_synth.add_argument("path")
    pal_synth.add_argument("--json", action="store_true")
    pal_synth.set_defaults(func=cmd_pallet)
    pal_cert = pal_sub.add_parser("certify", help="bounded-exhaustive certification")
    pal_cert.add_argument("path")
    pal_cert.add_argument("--depth", type=int, default=3)
    pal_cert.add_argument("--json", action="store_true")
    pal_cert.set_defaults(func=cmd_pallet)

    ton = sub.add_parser("ton", help="TON reference model: jetton accounting + wallet replay")
    ton_sub = ton.add_subparsers(dest="ton_command", required=True)
    ton_model = ton_sub.add_parser("model", help="print the reference operations and invariants")
    ton_model.add_argument("--json", action="store_true")
    ton_model.set_defaults(func=cmd_ton)
    ton_tact = ton_sub.add_parser("from-tact", help="recover receive handlers + guards from Tact source")
    ton_tact.add_argument("path")
    ton_tact.add_argument("--json", action="store_true")
    ton_tact.set_defaults(func=cmd_ton)
    ton_mft = ton_sub.add_parser(
        "model-from-tact",
        help="derive a TON model from a Tact surface, optionally certify it")
    ton_mft.add_argument("path")
    ton_mft.add_argument("--certify", action="store_true")
    ton_mft.add_argument("--depth", type=int, default=3)
    ton_mft.add_argument("--max-sequences", type=int, default=50_000)
    ton_mft.add_argument("--json", action="store_true")
    ton_mft.set_defaults(func=cmd_ton)
    ton_ffunc = ton_sub.add_parser("from-func", help="recover FunC entry points + op dispatch + guards")
    ton_ffunc.add_argument("path")
    ton_ffunc.add_argument("--json", action="store_true")
    ton_ffunc.set_defaults(func=cmd_ton)
    ton_mffunc = ton_sub.add_parser(
        "model-from-func",
        help="derive a TON model from a FunC surface, optionally certify it")
    ton_mffunc.add_argument("path")
    ton_mffunc.add_argument("--certify", action="store_true")
    ton_mffunc.add_argument("--depth", type=int, default=3)
    ton_mffunc.add_argument("--max-sequences", type=int, default=50_000)
    ton_mffunc.add_argument("--json", action="store_true")
    ton_mffunc.set_defaults(func=cmd_ton)
    ton_hunt = ton_sub.add_parser(
        "hunt",
        help="run the full hunt on a TON source tree (scan -> derive -> search -> certify -> verify)")
    ton_hunt.add_argument("path")
    ton_hunt.add_argument("--depth", type=int, default=3)
    ton_hunt.add_argument("--max-sequences", type=int, default=50_000)
    ton_hunt.add_argument("--control", default="",
                          help="guarded-twin source tree (the discriminating control)")
    ton_hunt.add_argument("--in-scope", action="store_true",
                          help="declare the asset within the authorized program scope")
    ton_hunt.add_argument("--authorized", action="store_true",
                          help="declare active testing authorized by the gate")
    ton_hunt.add_argument("--scope-ref", default="",
                          help="scope reference (program / policy URL)")
    ton_hunt.add_argument("--json", action="store_true")
    ton_hunt.set_defaults(func=cmd_ton)
    ton_cert = ton_sub.add_parser("certify", help="bounded-exhaustive certification of the reference model")
    ton_cert.add_argument("--vulnerable", action="store_true",
                          help="run the deliberate bug twin")
    ton_cert.add_argument("--depth", type=int, default=3)
    ton_cert.add_argument("--max-sequences", type=int, default=50_000)
    ton_cert.add_argument("--expect", choices=["any", "vulnerable", "guarded"], default="guarded")
    ton_cert.add_argument("--json", action="store_true")
    ton_cert.set_defaults(func=cmd_ton)
    ton_ledger = ton_sub.add_parser(
        "ledger",
        help="model a Tact tree's balance accounting (conservation + "
             "supply-authorization) and certify it -- the accounting model that "
             "complements `ton hunt`'s authorization model")
    ton_ledger.add_argument("path")
    ton_ledger.add_argument("--control", default="",
                            help="guarded-twin Tact tree (the discriminating control)")
    ton_ledger.add_argument("--depth", type=int, default=2)
    ton_ledger.add_argument("--max-sequences", type=int, default=20_000)
    ton_ledger.add_argument("--json", action="store_true")
    ton_ledger.set_defaults(func=cmd_ton)

    imp = sub.add_parser(
        "improve",
        help="ranked capability upgrades: status, compiler, model coverage, "
             "closed source, invariants, market, cross-chain, bounty, review, scale",
    )
    imps = imp.add_subparsers(dest="improve_sub", required=True)
    ist = imps.add_parser("status", help="show every ranked upgrade and its evidence")
    ist.add_argument("--json", action="store_true")
    ist.set_defaults(func=cmd_improve)

    iln = imps.add_parser(
        "learn", help="fold recorded outcomes into the strategy model and rank")
    iln.add_argument("--model", default="research/learning/strategy-model.json")
    iln.add_argument("--record", action="append", default=[],
                     help="a JSON record of outcomes or portfolio stages (repeatable)")
    iln.add_argument("--out", default="")
    iln.add_argument("--persist", action="store_true",
                     help="write the default model path when --out is absent")
    iln.add_argument("--json", action="store_true")
    iln.set_defaults(func=cmd_improve)

    icy = imps.add_parser(
        "cycle", help="measure, learn, re-order and re-measure one target")
    icy.add_argument("--target", required=True)
    icy.add_argument("--model", default="research/learning/strategy-model.json")
    icy.add_argument("--depth", type=int, default=2)
    icy.add_argument("--max-sequences", type=int, default=5000)
    icy.add_argument("--rounds", type=int, default=1)
    icy.add_argument("--seed", type=int, default=0)
    icy.add_argument("--no-persist", action="store_true")
    icy.add_argument("--out", default="")
    icy.add_argument("--json", action="store_true")
    icy.set_defaults(func=cmd_improve)

    iex = imps.add_parser("execution", help="compile a project and return its ABI-backed model")
    iex.add_argument("--root", required=True)
    iex.add_argument("--compatibility", required=True)
    iex.add_argument("--target-component", required=True)
    iex.add_argument("--repository", required=True)
    iex.add_argument("--commit", default="")
    iex.add_argument("--contract", default="")
    iex.add_argument("--timeout", type=int, default=600)
    iex.add_argument("--json", action="store_true")
    iex.set_defaults(func=cmd_improve)

    imc = imps.add_parser("model-coverage", help="report modelled and unmodelled source")
    imc.add_argument("path")
    imc.add_argument("--json", action="store_true")
    imc.set_defaults(func=cmd_improve)

    icl = imps.add_parser("closed", help="decompiled surface plus optional runtime witness")
    icl.add_argument("--runtime", required=True)
    icl.add_argument("--decompiled", default="")
    icl.add_argument("--witness", default="")
    icl.add_argument("--json", action="store_true")
    icl.set_defaults(func=cmd_improve)

    iin = imps.add_parser("invariants", help="propose invariants from source with provenance")
    iin.add_argument("paths", nargs="+")
    iin.add_argument("--json", action="store_true")
    iin.set_defaults(func=cmd_improve)

    imk = imps.add_parser("market", help="race declared searchers for an ordering opportunity")
    imk.add_argument("--searcher", action="append", required=True,
                     help="name:bid_wei[:latency_ms] (repeatable)")
    imk.add_argument("--victim-value", type=int, required=True)
    imk.add_argument("--block-time", type=int, default=12000)
    imk.add_argument("--our-name", default="us")
    imk.add_argument("--json", action="store_true")
    imk.set_defaults(func=cmd_improve)

    icx = imps.add_parser("crosschain", help="bridge replay or oracle freshness model")
    icx.add_argument("--dest-chain", type=int, default=0)
    icx.add_argument("--source-chain", action="append", type=int, default=[])
    icx.add_argument("--sender", action="append", default=[])
    icx.add_argument("--message-source", type=int, default=0)
    icx.add_argument("--message-dest", type=int, default=0)
    icx.add_argument("--message-sender", default="")
    icx.add_argument("--nonce", default="")
    icx.add_argument("--payload-hash", default="")
    icx.add_argument("--unauthenticated", action="store_true")
    icx.add_argument("--oracle-price", type=int)
    icx.add_argument("--oracle-updated-at", type=int, default=0)
    icx.add_argument("--now", type=int, default=0)
    icx.add_argument("--heartbeat", type=int, default=3600)
    icx.add_argument("--reference-price", type=int)
    icx.add_argument("--max-deviation-bps", type=int, default=500)
    icx.add_argument("--json", action="store_true")
    icx.set_defaults(func=cmd_improve)

    ib = imps.add_parser("bounty", help="evaluate, gate and package one finding")
    ib.add_argument("--finding", required=True)
    ib.add_argument("--policy", required=True)
    ib.add_argument("--candidate", default="")
    ib.add_argument("--json", action="store_true")
    ib.set_defaults(func=cmd_improve)

    ir = imps.add_parser("review", help="gate reviewer provenance before recording a review")
    ir.add_argument("--primary", default="")
    ir.add_argument("--probe", action="store_true")
    ir.add_argument("--allow-same-model", action="store_true")
    ir.add_argument("--json", action="store_true")
    ir.set_defaults(func=cmd_improve)

    isc = imps.add_parser("scale", help="bounded parallel ingestion of independent paths")
    isc.add_argument("paths", nargs="+")
    isc.add_argument("--workers", type=int, default=4)
    isc.add_argument("--json", action="store_true")
    isc.set_defaults(func=cmd_improve)

    ico = imps.add_parser("continuous", help="run one watch cycle and enqueue recommended leads")
    ico.add_argument("--state", default="research/bounty-monitor/state")
    ico.add_argument("--out", default="research/bounty-monitor")
    ico.add_argument("--registry", default=None)
    ico.add_argument("--target", action="append")
    ico.add_argument("--json", action="store_true")
    ico.set_defaults(func=cmd_improve)

    pf = sub.add_parser(
        "preflight",
        help="read a program's documents and exclude its known issues before any work")
    pf.add_argument("--program", required=True, help="program name (also the corpus slug)")
    pf.add_argument("--doc", action="append", default=[],
                    help="URL or file path of a program document (repeatable)")
    pf.add_argument("--issue", action="append", default=[],
                    help="a known issue the operator states directly (repeatable)")
    pf.add_argument("--kind", default="policy",
                    help="document kind: policy | known-issues | audit | disclosures")
    pf.add_argument("--root", default=DEFAULT_KNOWN_ROOT,
                    help="where per-program corpora are written")
    pf.add_argument("--timeout", type=float, default=25.0)
    pf.add_argument("--json", action="store_true")
    pf.set_defaults(func=cmd_preflight)

    ki = sub.add_parser("known-issues",
                        help="the excluded-issue corpus: list, check, screen")
    ki.add_argument("--corpus", default="", help="corpus JSON path")
    ki.add_argument("--program", default="", help="program name (resolved under --root)")
    ki.add_argument("--root", default=DEFAULT_KNOWN_ROOT)
    kisub = ki.add_subparsers(dest="sub", required=True)
    kil = kisub.add_parser("list", help="list the excluded issues")
    kil.add_argument("--json", action="store_true")
    kil.set_defaults(func=cmd_known_issues)
    kic = kisub.add_parser("check", help="check one candidate against the corpus")
    kic.add_argument("--text", default="", help="the candidate as free text")
    kic.add_argument("--finding", default="", help="a finding id in the findings repository")
    kic.add_argument("--dir", default="research/private/findings")
    kic.add_argument("--root-cause", action="store_true",
                     help="match by structured root cause (class + component/invariant)")
    kic.add_argument("--category", default="", help="vulnerability class for --root-cause")
    kic.add_argument("--component", default="",
                     help="contract/function/asset for --root-cause")
    kic.add_argument("--invariant", default="",
                     help="invariant family for --root-cause")
    kic.add_argument("--json", action="store_true")
    kic.set_defaults(func=cmd_known_issues)
    kisr = kisub.add_parser("screen",
                            help="screen a list of hypotheses; print the excluded ones")
    kisr.add_argument("--file", required=True, help="one hypothesis per line")
    kisr.add_argument("--json", action="store_true")
    kisr.set_defaults(func=cmd_known_issues)

    pp = sub.add_parser("probe", help="probe each selector from an unprivileged EOA and attribute state change")
    pp.add_argument("bytecode", nargs="?", help="runtime bytecode file path or 0x-hex string")
    pp.add_argument("--selector", action="append", help="4-byte selector (repeatable)")
    pp.add_argument("--bench", action="store_true", help="run the built-in bug-class benchmark")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_probe)

    eng = sub.add_parser("engage", help="program engagement workflow: plan, read-only run, report")
    engsub = eng.add_subparsers(dest="engage_command", required=True)
    ep = engsub.add_parser("plan", help="produce the engagement plan for a program")
    ep.add_argument("--program", required=True)
    ep.add_argument("--repo", default="")
    ep.add_argument("--contact", default="")
    ep.add_argument("--scope", default="")
    ep.add_argument("--json", action="store_true")
    ep.set_defaults(func=cmd_engage)
    er = engsub.add_parser("run", help="clone a target read-only and run the engines")
    er.add_argument("--program", required=True)
    er.add_argument("--repo", required=True)
    er.add_argument("--workdir", default=".agent_tmp/engage")
    er.add_argument("--keep", action="store_true")
    er.add_argument("--json", action="store_true")
    er.set_defaults(func=cmd_engage)
    et = engsub.add_parser("target", help="register a target in any form, model it, resume it")
    etsub = et.add_subparsers(dest="target_command", required=True)
    eta = etsub.add_parser("add", help="register a target from details, or from a name to find")
    eta.add_argument("--name", default="", help="the target's name (default: derived from the locator)")
    eta.add_argument("--repo", default="", help="a repository URL to clone read-only")
    eta.add_argument("--path", default="", help="a local tree or file")
    eta.add_argument("--address", default="", help="a deployed contract address")
    eta.add_argument("--service", default="", help="an authorized HTTP endpoint (read-only)")
    eta.add_argument("--program", default="", help="the bounty program this target belongs to")
    eta.add_argument("--policy", default="", help="the program's policy file")
    eta.add_argument("--scope", action="append", default=[], help="an in-scope asset (repeatable)")
    eta.add_argument("--authorized", action="store_true",
                     help="the operator's declaration that this target is authorized; a "
                          "repository or address target cannot be run without it")
    eta.add_argument("--authorization", default="",
                     help="the operator's verified AuthorizationRecord (JSON); a "
                          "service target cannot be inspected without it")
    eta.add_argument("--notes", default="")
    eta.add_argument("--discover", action="store_true",
                     help="search the early-discovery sources for --name instead of taking a locator")
    eta.add_argument("--sources", default="github", help="comma-separated discovery sources")
    eta.add_argument("--target-root", default="", help="where the ledger lives")
    eta.add_argument("--json", action="store_true")
    eta.set_defaults(func=cmd_engage)

    etl = etsub.add_parser("list", help="every registered target and its last verdict")
    etl.add_argument("--target-root", default="")
    etl.add_argument("--json", action="store_true")
    etl.set_defaults(func=cmd_engage)

    ets = etsub.add_parser("show", help="one target, its runs and its next action")
    ets.add_argument("target_id")
    ets.add_argument("--target-root", default="")
    ets.add_argument("--json", action="store_true")
    ets.set_defaults(func=cmd_engage)

    etr = etsub.add_parser("run", help="model the target: intake, scan (code + infrastructure), surface, policy, deployment")
    etr.add_argument("target_id")
    etr.add_argument("--target-root", default="")
    etr.add_argument("--workdir", default=".agent_tmp/targets")
    etr.add_argument("--rpc", default="", help="read-only RPC for an address target")
    etr.add_argument("--policy-text", default="", help="the policy text, when it is not a file")
    etr.add_argument("--keep", action="store_true", help="keep a cloned tree")
    etr.add_argument("--allow-private", action="store_true",
                     help="permit a private/loopback destination for a deliberate "
                          "local engagement (recorded, never inferred)")
    etr.add_argument("--json", action="store_true")
    etr.set_defaults(func=cmd_engage)

    etc = etsub.add_parser("continue", help="model the target and run the deepest engine the model supports")
    etc.add_argument("target_id")
    etc.add_argument("--target-root", default="")
    etc.add_argument("--workdir", default=".agent_tmp/targets")
    etc.add_argument("--depth", type=int, default=4)
    etc.add_argument("--poc", action="store_true")
    etc.add_argument("--rpc", default="")
    etc.add_argument("--keep", action="store_true")
    etc.add_argument("--allow-private", action="store_true")
    etc.add_argument("--json", action="store_true")
    etc.set_defaults(func=cmd_engage)

    erp = engsub.add_parser("report", help="render a finding to Markdown, email and PDF")
    erp.add_argument("--finding", required=True)
    erp.add_argument("--out", default="report")
    erp.add_argument("--findings-dir", default="research/private/findings")
    erp.add_argument("--force", action="store_true")
    erp.add_argument("--gate-record", default="",
                     help="candidate record (JSON): refuse to render unless the "
                          "official gate says A_SUBMISSION_READY")
    erp.add_argument("--dedupe", action="store_true",
                     help="with --gate-record, run the live duplicate check first")
    erp.add_argument("--no-cache", action="store_true")
    erp.add_argument("--cache", default="")
    erp.add_argument("--ttl", type=int, default=86400)
    erp.add_argument("--allow-fallback", action="store_true")
    erp.add_argument("--assume-known", action="store_true")
    erp.add_argument("--json", action="store_true")
    erp.set_defaults(func=cmd_engage)

    sib = sub.add_parser(
        "siblings",
        help="find sibling access-control asymmetry (a check on one path, missing on the next)",
    )
    sib.add_argument("root", nargs="?", default=".",
                     help="source tree to scan (default: current directory)")
    sib.add_argument("--json", action="store_true", help="render leads as JSON")
    sib.set_defaults(func=cmd_siblings)

    sc = sub.add_parser(
        "selector-clash",
        help="derive 4-byte selector clashes from a source tree (computed, not assumed)",
    )
    sc.add_argument("root", nargs="?", default=".",
                    help="source tree to scan (default: current directory)")
    sc.add_argument("--json", action="store_true", help="render the sweep as JSON")
    sc.set_defaults(func=cmd_selector_clash)

    wp = sub.add_parser("web-probe", help="read-only web probes plus opted-in active probes")
    wp.add_argument("url", help="the authorized base URL to probe")
    wp.add_argument("--param", default="q")
    wp.add_argument("--authorization", required=True, metavar="RECORD")
    wp.add_argument("--allow-private", action="store_true")
    wp.add_argument("--timeout", type=float, default=10.0)
    wp.add_argument("--header", action="append", default=[], metavar="NAME:VALUE",
                    help="a request header (a session cookie or API token), repeatable")
    wp.add_argument("--probe", action="append", default=[],
                    choices=["xss", "redirect", "cors", "sqli", "ssrf", "files",
                             "host-header", "csrf"],
                    help="run only this read-only probe family (repeatable)")
    wp.add_argument("--active", action="store_true",
                    help="also run the opted-in active probes (POST/BOLA/introspection)")
    wp.add_argument("--post-url", default="", help="form action for the stored-XSS probe")
    wp.add_argument("--field", default="", help="form field the stored payload is written to")
    wp.add_argument("--display-url", default="", help="page that renders the stored payload")
    wp.add_argument("--object-url", default="", help="object URL for the BOLA probe")
    wp.add_argument("--marker", default="", help="a string that proves the response is that object")
    wp.add_argument("--other-header", action="append", default=[], metavar="NAME:VALUE",
                    help="the second identity's headers (omitted = unauthenticated)")
    wp.add_argument("--graphql-url", default="", help="GraphQL endpoint to introspect")
    wp.add_argument("--collaborator", metavar="URL", help="remote collaborator URL for blind SSRF")
    wp.add_argument("--collaborator-poll", metavar="URL", help="poll URL that reports collaborator hits")
    wp.add_argument("--noise-profile", choices=["quiet", "balanced", "aggressive"],
                    help="pace every request through the noise governor")
    wp.add_argument("--record", action="store_true",
                    help="record each observed lead in the findings repository")
    wp.add_argument("--reproduce", action="store_true",
                    help="re-run every lead through a second HTTP implementation")
    wp.add_argument("--control", default="", metavar="URL",
                    help="control origin the same request must NOT fire against")
    wp.add_argument("--engine", default="raw", choices=["raw", "curl", "chromium"],
                    help="the second implementation (chromium is a distinct family)")
    wp.add_argument("--browser", default="", metavar="PATH",
                    help="chromium/chrome binary for --engine chromium")
    wp.add_argument("--victim-path", default="", help="the victim path that promotes a lead")
    wp.add_argument("--evidence-dir", default="")
    wp.add_argument("--findings-dir", default="")
    wp.add_argument("--findings-name", default="findings")
    wp.add_argument("--json", action="store_true")
    wp.set_defaults(func=cmd_web_probe)
    wc = sub.add_parser(
        "web-congruence",
        help="the authorization gate must not depend on how a request is spelled")
    wc.add_argument("url", help="the authorized URL whose gate is tested")
    wc.add_argument("--authorization", required=True, metavar="RECORD")
    wc.add_argument("--allow-private", action="store_true")
    wc.add_argument("--timeout", type=float, default=10.0)
    wc.add_argument("--header", action="append", default=[], metavar="NAME:VALUE",
                    help="a request header (a session cookie or API token), repeatable")
    wc.add_argument("--axes", action="append", default=[],
                    choices=["path", "method", "header"],
                    help="the equivalence axes to exercise (default: all three)")
    wc.add_argument("--marker", default="",
                    help="a string that proves the response is the protected object")
    wc.add_argument("--other-header", action="append", default=[], metavar="NAME:VALUE",
                    help="the second identity's headers; adds the different-gate relation")
    wc.add_argument("--replicate", type=int, default=2,
                    help="send each request this many times; a repeat that disagrees "
                         "is VOLATILE and no conclusion is drawn (default 2)")
    wc.add_argument("--noise-profile", choices=["quiet", "balanced", "aggressive"],
                    help="pace every request through the noise governor")
    wc.add_argument("--record", action="store_true",
                    help="record each lead in the findings repository through the evidence gate")
    wc.add_argument("--victim-path", default="", help="the victim path that promotes a lead")
    wc.add_argument("--evidence-dir", default="")
    wc.add_argument("--findings-dir", default="")
    wc.add_argument("--findings-name", default="findings")
    wc.add_argument("--json", action="store_true")
    wc.set_defaults(func=cmd_web_congruence)
    selc = sub.add_parser(
        "select-contract",
        help="pick the contract whose selectors cover the deployment's dispatch table")
    selc.add_argument("source", help="the source tree to choose from")
    selc.add_argument("--runtime", metavar="FILE",
                      help="runtime bytecode as hex (offline, no RPC)")
    selc.add_argument("--chain", default="mainnet")
    selc.add_argument("--address", default="", help="the deployed address to read")
    selc.add_argument("--rpc", default="", help="an explicit RPC endpoint")
    selc.add_argument("--json", action="store_true")
    selc.set_defaults(func=cmd_select_contract)
    wc = sub.add_parser("web-crawl", help="bounded same-origin read-only crawl (endpoints + params)")
    wc.add_argument("url")
    wc.add_argument("--authorization", required=True, metavar="RECORD")
    wc.add_argument("--allow-private", action="store_true")
    wc.add_argument("--max-pages", type=int, default=20)
    wc.add_argument("--max-depth", type=int, default=2)
    wc.add_argument("--timeout", type=float, default=10.0)
    wc.add_argument("--header", action="append", default=[], metavar="NAME:VALUE")
    wc.add_argument("--runtime", action="store_true", help="capture JS API calls with Playwright")
    wc.add_argument("--browser", metavar="PATH", help="Chromium binary for runtime capture")
    wc.add_argument("--noise-profile", choices=["quiet", "balanced", "aggressive"])
    wc.add_argument("--json", action="store_true")
    wc.set_defaults(func=cmd_web_crawl)
    wsc = sub.add_parser(
        "web-scan",
        help="crawl an authorized origin, then drive httpx/nuclei/dalfox/... on it")
    wsc.add_argument("url")
    wsc.add_argument("--authorization", required=True, metavar="RECORD")
    wsc.add_argument("--asset", default="", help="the authorized asset name the gate checks")
    wsc.add_argument("--header", action="append", default=[], metavar="NAME:VALUE")
    wsc.add_argument("--allow-private", action="store_true")
    wsc.add_argument("--tools", nargs="+", default=["httpx", "nuclei"],
                     choices=["httpx", "nuclei", "dalfox", "katana", "wafw00f",
                              "arjun", "ffuf", "gobuster", "sqlmap"])
    wsc.add_argument("--wordlist", help="wordlist for ffuf/gobuster")
    wsc.add_argument("--max-pages", type=int, default=20)
    wsc.add_argument("--max-depth", type=int, default=2)
    wsc.add_argument("--max-targets", type=int, default=10)
    wsc.add_argument("--timeout", type=float, default=10.0)
    wsc.add_argument("--tool-timeout", type=int, default=600)
    wsc.add_argument("--severity", default="", help="nuclei severity filter")
    wsc.add_argument("--runtime", action="store_true")
    wsc.add_argument("--browser", metavar="PATH")
    wsc.add_argument("--noise-profile", choices=["quiet", "balanced", "aggressive"])
    wsc.add_argument("--evidence-dir", default="")
    wsc.add_argument("--json", action="store_true")
    wsc.set_defaults(func=cmd_web_scan)
    wsetup = sub.add_parser("web-setup", help="check or install the JS runtime capture (Playwright)")
    wsetup.add_argument("--install", action="store_true", help="install Playwright and its browser")
    wsetup.add_argument("--browser", metavar="PATH", help="verify a Chromium binary instead")
    wsetup.add_argument("--json", action="store_true")
    wsetup.set_defaults(func=cmd_web_setup)
    w3 = sub.add_parser(
        "web3",
        help="analyse a dApp frontend for transaction/signature construction risks "
             "(a lead, never a finding)")
    w3.add_argument("path", help="the frontend tree (JS/TS/HTML) to analyse")
    w3.add_argument("--record", action="store_true",
                    help="write each lead as an UNCONFIRMED findings-repository record")
    w3.add_argument("--findings", default="", help="findings repository directory")
    w3.add_argument("--json", action="store_true")
    w3.set_defaults(func=cmd_web3)

    gt = sub.add_parser(
        "guard-trace",
        help="trace the auth/guard around a service's handlers "
             "(a GUARDED tree suppresses an 'exposed endpoint' lead)")
    gt.add_argument("path", help="the service tree to trace")
    gt.add_argument("--json", action="store_true")
    gt.set_defaults(func=cmd_guard_trace)

    return p


def cmd_probe(args: argparse.Namespace) -> int:
    from .probe import probe

    if args.bench:
        from .probe_bench import benchmark

        result = benchmark()
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            for case in result.cases:
                ok = "ok" if case.correct else "FAIL"
                print(f"{ok:4} {case.name:22} expect={case.expect} flagged={case.flagged}")
            print(f"recall={result.recall:.2f} specificity={result.specificity:.2f} passed={result.passed}")
        return 0 if result.passed else 1

    if not args.bytecode or not args.selector:
        import sys

        print("probe: pass <bytecode> and --selector, or --bench", file=sys.stderr)
        return 2

    raw = args.bytecode
    code = bytes.fromhex(raw[2:]) if raw.startswith("0x") else Path(raw).read_bytes()
    results = probe(code, args.selector)
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            lead = "LEAD" if r.is_lead else ""
            print(f"{r.selector}  {r.outcome:8} {lead:5} {r.revert_error or ''}")
    return 0


def cmd_engage(args: argparse.Namespace) -> int:
    import sys
    from .engage import Program, plan, render_plan, render_report, run

    if args.engage_command == "plan":
        program = Program(name=args.program, repo=args.repo, contact=args.contact, scope=args.scope)
        result = plan(program)
        print(json.dumps(result.to_dict(), indent=2) if args.json else render_plan(result))
        return 0

    if args.engage_command == "run":
        program = Program(name=args.program, repo=args.repo)
        result = run(program, args.workdir, keep=args.keep)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(f"status: {result.status}")
            print(f"tree digest: {result.tree_digest or '(none)'}")
            print(f"languages: {result.languages or '(none)'}")
            print(f"flags: {result.flag_count}")
            for note in result.notes:
                print(f"note: {note}")
        return 0 if result.status != "BLOCKED" else 2

    if args.engage_command == "target":
        from .engage.targets import (
            DEFAULT_TARGET_ROOT,
            TargetLedger,
            continue_target,
            discover,
            model_target,
            render_markdown,
        )

        root = getattr(args, "target_root", "") or DEFAULT_TARGET_ROOT
        ledger = TargetLedger(root)
        command = args.target_command

        if command == "add":
            specs = []
            if getattr(args, "discover", False):
                if not args.name:
                    print("engage target: --discover needs --name", file=sys.stderr)
                    return 2
                outcome = discover(args.name, sources=tuple(
                    part.strip() for part in args.sources.split(",") if part.strip()))
                if outcome.status == "GAP":
                    print(f"engage target: the search for {args.name!r} had gaps: "
                          f"{outcome.gaps}", file=sys.stderr)
                    return 2
                if outcome.status == "NO_MATCH":
                    print(f"engage target: {outcome.searched} candidate(s) searched, none "
                          f"matched {args.name!r}; the early-discovery sources list new "
                          "targets, so an established one must be supplied with --repo",
                          file=sys.stderr)
                    return 1
                if args.json:
                    print(json.dumps(outcome.to_dict(), indent=2))
                else:
                    for spec in outcome.specs:
                        print(f"{spec['kind']:12} {spec['name']}  {spec['locator']}")
                    print(f"\n{len(outcome.specs)} of {outcome.searched} candidate(s) matched; "
                          "each is an unauthorized lead -- confirm scope, then register "
                          "with --authorized")
                return 0
            locator, kind = args.path, "tree"
            if args.repo:
                locator, kind = args.repo, "repository"
            elif args.address:
                locator, kind = args.address, "address"
            elif args.service:
                locator, kind = args.service, "service"
            if not locator:
                print("engage target: give --path, --repo, --address or --service",
                      file=sys.stderr)
                return 2
            name = args.name or Path(locator).name or locator
            try:
                spec = ledger.add(name, kind, locator, program=args.program,
                                  policy=args.policy, scope=tuple(args.scope),
                                  authorized=bool(args.authorized),
                                  authorization=args.authorization, notes=args.notes)
            except ValueError as exc:
                print(f"engage target: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(spec.to_dict(), indent=2) if args.json
                  else f"registered {spec.target_id} ({spec.kind}) at {spec.locator}")
            return 0

        if command == "list":
            specs = ledger.all()
            if args.json:
                print(json.dumps([s.to_dict() for s in specs], indent=2))
            else:
                for spec in specs:
                    print(f"{spec.target_id:32} {spec.kind:11} "
                          f"{(spec.state.get('verdict') or '-'):10} {spec.locator}")
            return 0

        spec = ledger.get(args.target_id)
        if spec is None:
            print(f"engage target: no target {args.target_id!r} in {root}", file=sys.stderr)
            return 2

        if command == "show":
            if args.json:
                print(json.dumps(spec.to_dict(), indent=2))
                return 0
            run = spec.runs[-1] if spec.runs else None
            if run is None:
                print(f"# Target: {spec.name}\n\nregistered, never modelled")
                return 0
            from .engage.targets import ModelStep, TargetRun
            last = TargetRun(
                target_id=run["target_id"], started_at=run["started_at"],
                finished_at=run["finished_at"],
                steps=tuple(ModelStep(**step) for step in run["steps"]),
                verdict=run["verdict"], next_action=run["next_action"],
                languages=run.get("languages") or {}, leads=run.get("leads", 0),
                notes=tuple(run.get("notes") or ()),
            )
            print(render_markdown(spec, last))
            return 0

        if spec.kind in ("repository", "address", "service") and not spec.authorized:
            print(f"engage target: {spec.target_id} is a {spec.kind} target and is not "
                  "authorized; re-register it with --authorized once scope is confirmed",
                  file=sys.stderr)
            return 2

        if command == "run":
            run = model_target(spec, workdir=args.workdir, keep=args.keep,
                               rpc=args.rpc, policy_text=args.policy_text,
                               allow_private=args.allow_private)
            ledger.record(spec, run)
            if args.json:
                print(json.dumps(run.to_dict(), indent=2))
            else:
                for step in run.steps:
                    print(f"{step.key:10} {step.status:14} {step.detail}")
                print(f"verdict: {run.verdict}")
                print(f"next: {run.next_action}")
            return 0 if run.verdict != "BLOCKED" else 2

        if command == "continue":
            run, result = continue_target(spec, workdir=args.workdir, depth=args.depth,
                                          poc=args.poc, rpc=args.rpc, keep=args.keep,
                                          allow_private=args.allow_private)
            ledger.record(spec, run)
            payload = {"run": run.to_dict(), "engine": result}
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                for step in run.steps:
                    print(f"{step.key:10} {step.status:14} {step.detail}")
                print(f"verdict: {run.verdict}")
                if result:
                    print(f"engine: {result.get('status')} {result.get('contract', '')} "
                          f"{result.get('reason', '')}".rstrip())
                print(f"next: {run.next_action}")
            return 0 if run.verdict != "BLOCKED" else 2

    if args.engage_command == "report":
        from .findings import FindingRepository
        gate_ref = getattr(args, "gate_record", "")
        if gate_ref:
            from .bounty import CandidateRecord, gate_candidate

            try:
                candidate = CandidateRecord.from_dict(
                    json.loads(Path(gate_ref).read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                print(f"engage: cannot read candidate record: {exc}", file=sys.stderr)
                return 2
            if getattr(args, "dedupe", False):
                from .bounty.dedupe import dedupe_candidate
                from .intelligence import QueryCache, SearchRouter, default_cache_dir

                cache = None if getattr(args, "no_cache", False) else QueryCache(
                    getattr(args, "cache", "") or default_cache_dir(),
                    ttl=getattr(args, "ttl", 86400))
                dedupe_candidate(candidate, searcher=SearchRouter(), cache=cache,
                                 allow_fallback=getattr(args, "allow_fallback", True),
                                 assume_known=getattr(args, "assume_known", False))
            outcome = gate_candidate(candidate)
            if not outcome.submission_ready:
                print(f"engage: not submission-ready ({outcome.disposition}): "
                      + "; ".join(outcome.blockers), file=sys.stderr)
                return 1
            print(f"gate {outcome.disposition} ({outcome.determination})")
        repo = FindingRepository(args.findings_dir)
        record = repo.get(args.finding)
        if record is None:
            print(f"engage: no finding {args.finding} in {args.findings_dir}", file=sys.stderr)
            return 2
        try:
            paths = render_report(record, args.out, force=args.force)
        except PermissionError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(paths, indent=2))
        else:
            for kind, path in paths.items():
                print(f"{kind}: {path}")
        return 0

    return 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
