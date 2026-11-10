"""BLACKHEART command-line interface.

Subcommands map to the engagement workflow. Active-testing commands require a
verified AUTHORIZED decision; the CLI turns a refused gate into a non-zero exit with
a clear reason instead of proceeding.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .authorization import AuthorizationError
from .engagement import Engagement
from .models import CONFIRMED, AttackChain, AttackerObjective, Finding
from .objectives import ObjectiveEngine
from .chains import ChainGenerator
from .programs import ProgramRegistry
from .surface import declared_surface, scan_solidity
from .toolchain import load_registry, save_report, verify_all
from .util import read_json, utc_stamp, write_json
from .verification import Verifier

DEFAULT_ROOT = os.environ.get("BLACKHEART_ROOT", "research/private")


def _print(obj: Any) -> None:
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False))


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_version(_args: argparse.Namespace) -> int:
    _print({"blackheart": __version__, "root": DEFAULT_ROOT})
    return 0


def cmd_programs(args: argparse.Namespace) -> int:
    reg = ProgramRegistry()
    if args.program:
        _print(reg.load(args.program).to_dict())
    else:
        _print({"programs": reg.list_programs()})
    return 0


def cmd_authorize(args: argparse.Namespace) -> int:
    reg = ProgramRegistry()
    program = reg.load(args.program)
    root = args.root or DEFAULT_ROOT
    eng = Engagement(program, os.path.join(root, args.program), asset=args.asset or None)
    record = eng.verify_authorization()
    decision = eng.decide()
    _print(
        {
            "authorization_record": record,
            "decision": decision.to_dict(),
            "active_testing_allowed": decision.allows_active_testing,
        }
    )
    return 0 if decision.allows_active_testing or args.passive_ok else 2


def cmd_objectives(args: argparse.Namespace) -> int:
    reg = ProgramRegistry()
    program = reg.load(args.program)
    root = args.root or DEFAULT_ROOT
    eng = Engagement(program, os.path.join(root, args.program), asset=args.asset or None)

    entry_points: list[str] = []
    trust_boundaries: list[str] = []
    if args.solidity:
        surface = scan_solidity(args.solidity)
        entry_points = [e.name for e in surface.entry_points]
        trust_boundaries = surface.trust_boundaries
        write_json(os.path.join(eng.root, "attack_surface.json"), surface.to_dict())
    elif args.endpoints:
        endpoints = read_json(args.endpoints, default=[])
        surface = declared_surface(eng.asset, endpoints)
        entry_points = [e.name for e in surface.entry_points]
        trust_boundaries = surface.trust_boundaries

    objectives = eng.generate_objectives(entry_points, trust_boundaries, args.categories)
    engine = ObjectiveEngine()
    _print({"count": len(objectives), "objectives": [o.to_dict() for o in engine.prioritize(objectives)]})
    return 0


def cmd_chains(args: argparse.Namespace) -> int:
    reg = ProgramRegistry()
    program = reg.load(args.program)
    root = args.root or DEFAULT_ROOT
    eng = Engagement(program, os.path.join(root, args.program), asset=args.asset or None)
    engine = ObjectiveEngine()
    objectives = engine.generate(target=eng.asset)
    chains = eng.generate_chains(objectives, contracts=args.contracts)
    _print({"count": len(chains), "chains": [c.to_dict() for c in chains]})
    return 0


def cmd_surface(args: argparse.Namespace) -> int:
    """Map the attack surface of Solidity sources or a declared endpoint list."""
    if args.solidity:
        surface = scan_solidity(args.solidity)
    elif args.endpoints:
        endpoints = read_json(args.endpoints, default=[])
        surface = declared_surface(args.target or "target", endpoints)
    else:
        print("error: pass --solidity <path> or --endpoints <json>", file=sys.stderr)
        return 1
    if args.out:
        write_json(args.out, surface.to_dict())
    _print(surface.to_dict())
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    if args.registry:
        report = verify_all(load_registry(args.registry))
    else:
        report = verify_all()
    if args.out:
        save_report(report, args.out)
    _print(report)
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    """Run the stateful invariant-breaking engine against the bundled fixture."""
    reg = ProgramRegistry()
    program = reg.load(args.program)
    root = args.root or DEFAULT_ROOT
    eng = Engagement(program, os.path.join(root, args.program), asset=args.asset or None)
    try:
        eng.require_active()
    except AuthorizationError as exc:
        print(f"AUTHORIZATION REFUSED: {exc}", file=sys.stderr)
        return 2

    from .harness.fixture import build_fixture_harness

    harness = build_fixture_harness(vulnerable=not args.fixed)
    result = eng.run_stateful_hunt(
        system_factory=harness.system_factory,
        invariants=harness.invariants,
        runs=args.runs,
        steps=args.steps,
        seed=args.seed,
        arg_generators=harness.arg_generators,
        reachability=harness.reachability,
    )
    _print(result)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify a finding JSON against the quality gates and challenges."""
    finding_data = read_json(args.finding)
    if finding_data is None:
        print(f"cannot read finding: {args.finding}", file=sys.stderr)
        return 1
    if "finding" in finding_data:
        finding_data = finding_data["finding"]
    finding = Finding(**{k: v for k, v in finding_data.items() if k in Finding.__dataclass_fields__})
    verifier = Verifier()
    if args.gates:
        # Explicit gate evidence overrides the finding's own record.
        verifier.apply_gates(finding, read_json(args.gates, default={}))
    else:
        # Normalise embedded gates, which may be written as {"pass": bool, "note": str}.
        verifier.apply_gates(finding, finding.gates)
    result = verifier.verify(finding)
    _print(dict(result))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .report import ReportGenerator, assert_reportable

    finding_data = read_json(args.finding)
    if finding_data is None:
        print(f"cannot read finding: {args.finding}", file=sys.stderr)
        return 1
    if "finding" in finding_data:
        finding_data = finding_data["finding"]
    finding = Finding(**{k: v for k, v in finding_data.items() if k in Finding.__dataclass_fields__})
    try:
        assert_reportable(finding)
    except AssertionError as exc:
        print(f"refusing to render report: {exc}", file=sys.stderr)
        return 1
    if finding.classification != CONFIRMED and not args.allow_hypothesis:
        print(
            f"refusing to render a submission-ready report for a {finding.classification} finding; "
            "run `verify` first, or pass --allow-hypothesis to render it clearly labelled as a hypothesis",
            file=sys.stderr,
        )
        return 1
    gen = ReportGenerator(args.out or os.path.join(DEFAULT_ROOT, "reports"))
    paths = gen.generate(finding)
    _print(paths)
    return 0


def cmd_ledger(args: argparse.Namespace) -> int:
    reg = ProgramRegistry()
    program = reg.load(args.program)
    root = args.root or DEFAULT_ROOT
    eng = Engagement(program, os.path.join(root, args.program), asset=args.asset or None)
    _print(eng.summary())
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="blackheart", description="Adversarial exploit engine")
    p.add_argument("--root", default=None, help=f"private engagement root (default {DEFAULT_ROOT})")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("version").set_defaults(func=cmd_version)

    sp = sub.add_parser("programs", help="list or show bounty programs")
    sp.add_argument("--program", default=None)
    sp.set_defaults(func=cmd_programs)

    sp = sub.add_parser("authorize", help="run the authorization gate for a program")
    sp.add_argument("program")
    sp.add_argument("--asset", default=None)
    sp.add_argument("--passive-ok", action="store_true", help="exit 0 even if only passive review is allowed")
    sp.set_defaults(func=cmd_authorize)

    sp = sub.add_parser("objectives", help="generate structured attacker objectives")
    sp.add_argument("program")
    sp.add_argument("--asset", default=None)
    sp.add_argument("--solidity", default=None, help="path to Solidity sources for static surface mapping")
    sp.add_argument("--endpoints", default=None, help="JSON file with declared endpoints")
    sp.add_argument("--categories", nargs="*", default=None)
    sp.set_defaults(func=cmd_objectives)

    sp = sub.add_parser("chains", help="generate attack chains")
    sp.add_argument("program")
    sp.add_argument("--asset", default=None)
    sp.add_argument("--contracts", nargs="*", default=None)
    sp.set_defaults(func=cmd_chains)

    sp = sub.add_parser("surface", help="map entry points and trust boundaries")
    sp.add_argument("--solidity", default=None, help="path to Solidity sources")
    sp.add_argument("--endpoints", default=None, help="JSON file with declared endpoints")
    sp.add_argument("--target", default=None, help="target name for a declared surface")
    sp.add_argument("--out", default=None, help="write the surface map to this path")
    sp.set_defaults(func=cmd_surface)

    sp = sub.add_parser("tools", help="verify the security toolchain")
    sp.add_argument("--registry", default=None)
    sp.add_argument("--out", default=None)
    sp.set_defaults(func=cmd_tools)

    sp = sub.add_parser("hunt", help="run stateful invariant breaking on the bundled fixture")
    sp.add_argument("program")
    sp.add_argument("--asset", default=None)
    sp.add_argument("--runs", type=int, default=400)
    sp.add_argument("--steps", type=int, default=30)
    sp.add_argument("--seed", type=int, default=0)
    sp.add_argument("--fixed", action="store_true", help="hunt the fixed variant (differential control)")
    sp.set_defaults(func=cmd_hunt)

    sp = sub.add_parser("verify", help="verify a finding against the quality gates")
    sp.add_argument("finding")
    sp.add_argument("--gates", default=None, help="JSON gate evidence")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("report", help="render a submission-ready report")
    sp.add_argument("finding")
    sp.add_argument("--out", default=None)
    sp.add_argument(
        "--allow-hypothesis",
        action="store_true",
        help="render a non-CONFIRMED finding, clearly labelled as a hypothesis",
    )
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("ledger", help="show engagement ledger summary")
    sp.add_argument("program")
    sp.add_argument("--asset", default=None)
    sp.set_defaults(func=cmd_ledger)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AuthorizationError as exc:
        print(f"AUTHORIZATION REFUSED: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
