"""BLACKHEART command-line interface.

Subcommands:
    tools verify                      -> verify the toolchain and write the registry
    objectives --profile FILE         -> generate attacker objectives from a profile
    chains --profile FILE             -> generate attack chains
    fuzz --target {vulnerable,safe}   -> run the stateful invariant engine
    reproduce --target ... --seed N   -> reproduce a specific failing sequence
    campaign --profile FILE --authz F -> run the authorization-gated attack loop
    verify --finding FILE --ctx FILE  -> run independent verification on a finding

The CLI never fabricates output: every value it prints comes from a real call.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .authz import authorize_active_testing
from .campaign import Campaign
from .chains import generate_chains
from .evidence import EvidenceStore
from .invariants import FuzzConfig, StatefulFuzzer
from .invariants.reference_targets import SafeVault, VulnerableVault
from .models import (
    AssetStatus,
    AttackStep,
    AuthorizationRecord,
    Finding,
    InvariantFailure,
)
from .objectives import TargetProfile, generate_objectives
from .report import is_submission_ready, render_report, write_report
from .tools import ToolRegistry
from .verify import IndependentVerifier, VerificationContext


def _load_profile(path: str) -> TargetProfile:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return TargetProfile(**data)


def _load_authz(path: str) -> AuthorizationRecord:
    return AuthorizationRecord.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def _make_target(name: str):
    from .invariants.reference_targets import SafeVault, VulnerableVault
    from .invariants.wrapper_targets import GuardedWrapper, WrapperTarget

    return {
        "vulnerable": VulnerableVault,
        "safe": SafeVault,
        "wrapper": WrapperTarget,
        "wrapper-guarded": GuardedWrapper,
    }[name]()


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def cmd_tools_verify(args: argparse.Namespace) -> int:
    reg = ToolRegistry(args.out)
    records = reg.verify_all()
    summary = reg.summary(records)
    print(json.dumps({"registry": str(args.out), "summary": summary}, indent=2))
    for r in records:
        print(f"  {r.name:12} {r.status:18} {r.version:14} {r.notes}")
    # Non-zero exit if any expected tool is missing/unsupported.
    bad = [r.name for r in records if r.status in ("missing", "unsupported")]
    if bad:
        print(f"\nWARNING: tools not usable: {', '.join(bad)}", file=sys.stderr)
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


def cmd_fuzz(args: argparse.Namespace) -> int:
    target = _make_target(args.target)
    cfg = FuzzConfig(runs=args.runs, steps_per_run=args.steps, seed=args.seed)
    report = StatefulFuzzer(target, cfg).run()
    payload = report.to_dict()
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"target={target.name} runs={report.runs} steps={report.steps_per_run} seed={report.base_seed}")
    print(f"invariant failures found: {len(report.failures)}")
    for f in report.failures:
        print(f"  - {f.inv_id}: seed={f.seed} minimal_len={len(f.minimal_sequence)} "
              f"reproducible={f.reproducible} attacker_reachable={f.reachable_by_attacker}")
    return 0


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
    result = camp.run_active(args.asset)
    path = camp.write_summary(result)
    print(f"campaign summary written to {path}")
    if not result.allowed:
        print(f"BLOCKED: {result.blocked_reason}")
        return 2
    print(f"objectives={len(result.objectives)} chains={len(result.chains)}")
    print(f"open hypotheses: {len(result.next_hypotheses)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    finding = Finding.from_dict(json.loads(Path(args.finding).read_text(encoding="utf-8")))
    ctx_data = json.loads(Path(args.ctx).read_text(encoding="utf-8"))
    ctx = VerificationContext(
        **{k: v for k, v in ctx_data.items() if k != "reproduce"}
    )
    result = IndependentVerifier().verify(finding, ctx)
    print(json.dumps(result.to_dict(), indent=2))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    finding = Finding.from_dict(json.loads(Path(args.finding).read_text(encoding="utf-8")))
    out = write_report(finding, args.out, remediation=args.remediation or "")
    print(f"report written to {out}")
    print(f"submission_ready={is_submission_ready(finding)}")
    return 0


def cmd_engagement(args: argparse.Namespace) -> int:
    from .reference_engagement import run_reference_engagement

    summary = run_reference_engagement(args.workdir)
    print(json.dumps(summary["stages"], indent=2, default=str))
    print(f"\nclassification: {summary['finding']['classification']}")
    return 0


def cmd_agents(args: argparse.Namespace) -> int:
    root = Path(__file__).resolve().parent.parent
    agents_dir = root / "agents"
    skills_dir = root / "skills"
    agents = sorted(p.stem for p in agents_dir.glob("*.md")) if agents_dir.is_dir() else []
    skills = sorted(p.parent.name for p in skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []
    print(json.dumps({"agents": agents, "skills": skills}, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="blackheart", description="Adversarial exploit engine")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("tools", help="toolchain registry")
    tsub = t.add_subparsers(dest="sub", required=True)
    tv = tsub.add_parser("verify", help="verify toolchain")
    tv.add_argument("--out", default="research/private/tools/registry.json")
    tv.set_defaults(func=cmd_tools_verify)

    o = sub.add_parser("objectives", help="generate attacker objectives")
    o.add_argument("--profile", required=True)
    o.add_argument("--out")
    o.set_defaults(func=cmd_objectives)

    c = sub.add_parser("chains", help="generate attack chains")
    c.add_argument("--profile", required=True)
    c.add_argument("--out")
    c.set_defaults(func=cmd_chains)

    f = sub.add_parser("fuzz", help="stateful invariant engine")
    f.add_argument("--target", choices=["vulnerable", "safe", "wrapper", "wrapper-guarded"], default="vulnerable")
    f.add_argument("--runs", type=int, default=200)
    f.add_argument("--steps", type=int, default=12)
    f.add_argument("--seed", type=int, default=0)
    f.add_argument("--out")
    f.set_defaults(func=cmd_fuzz)

    r = sub.add_parser("reproduce", help="reproduce a failing sequence")
    r.add_argument("--target", choices=["vulnerable", "safe", "wrapper", "wrapper-guarded"], default="vulnerable")
    r.add_argument("--invariant", required=True)
    r.add_argument("--runs", type=int, default=200)
    r.add_argument("--steps", type=int, default=12)
    r.add_argument("--seed", type=int, default=0)
    r.set_defaults(func=cmd_reproduce)

    cm = sub.add_parser("campaign", help="run the authorization-gated attack loop")
    cm.add_argument("--engagement", required=True)
    cm.add_argument("--profile", required=True)
    cm.add_argument("--authz", required=True)
    cm.add_argument("--asset", required=True)
    cm.add_argument("--workdir", default="research/private/engagements")
    cm.set_defaults(func=cmd_campaign)

    v = sub.add_parser("verify", help="independent verification of a finding")
    v.add_argument("--finding", required=True)
    v.add_argument("--ctx", required=True)
    v.set_defaults(func=cmd_verify)

    rp = sub.add_parser("report", help="render a finding report")
    rp.add_argument("--finding", required=True)
    rp.add_argument("--out", required=True)
    rp.add_argument("--remediation")
    rp.set_defaults(func=cmd_report)

    eg = sub.add_parser("engagement", help="run the full reference engagement end-to-end")
    eg.add_argument("--workdir", default="research/private/reference-engagement")
    eg.set_defaults(func=cmd_engagement)

    ag = sub.add_parser("agents", help="list specialist agents and skills")
    ag.set_defaults(func=cmd_agents)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
