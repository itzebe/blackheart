"""``blackheart forgotten`` -- forgotten-path and assumption-breaking discovery.

Subcommands, each a thin read-only view over a real run:

  ``assumptions``  derive the implicit assumptions a target rests on (no execution)
  ``paths``        enumerate the reachable-but-overlooked execution paths
  ``plan``         the applicable environment mutations and why each applies
  ``mutations``    the mutation catalogue
  ``discover``     run both axes, judge the differentials, verify with a control
  ``benchmark``    measure the enhanced engine against the existing pipeline
  ``fixtures``     list the controlled local fixtures and their guarded controls

Every number printed comes from a real run on a local target. Nothing is fabricated,
and nothing here touches a network or a live system.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional


def _load_target(args: Any) -> Optional[Any]:
    """Resolve ``--fixture`` / ``--target`` to an executable local target."""
    fixture = getattr(args, "fixture", "") or ""
    if fixture:
        from .fixtures import forgotten_names, make_forgotten

        if fixture not in forgotten_names():
            print(json.dumps({"error": f"unknown fixture {fixture!r}",
                              "known": forgotten_names()}, indent=2))
            return None
        return make_forgotten(fixture)

    target = getattr(args, "target", "") or ""
    if target:
        from ..invariants.registry import make_target

        return make_target(target)
    return None


def _control_factory(args: Any):
    """A factory for the guarded control of the fixture under test, if named."""
    guarded = getattr(args, "control", "") or ""
    if not guarded:
        fixture = getattr(args, "fixture", "") or ""
        if fixture:
            from .fixtures import guarded_name

            guarded = guarded_name(fixture) or ""
    if not guarded:
        return None
    from .fixtures import make_forgotten

    return lambda: make_forgotten(guarded)


def _factory_for(args: Any):
    fixture = getattr(args, "fixture", "") or ""
    if fixture:
        from .fixtures import make_forgotten

        return lambda: make_forgotten(fixture)
    target = getattr(args, "target", "") or ""
    if target:
        from ..invariants.registry import make_target

        return lambda: make_target(target)
    return None


def _emit(payload: dict, out: str) -> None:
    if out:
        Path(out).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def cmd_forgotten(args: Any) -> int:
    """Dispatch ``blackheart forgotten <sub>``."""
    sub = args.sub

    if sub == "mutations":
        from .mutations import MUTATIONS

        print(json.dumps([m.to_dict() for m in MUTATIONS], indent=2))
        return 0

    if sub == "fixtures":
        from .fixtures import FORGOTTEN_PAIRS

        rows = [{"vulnerable": v, "guarded": g, "invariant": inv,
                 "seeded_assumption_break": seeded, "description": desc}
                for v, g, inv, desc, seeded in FORGOTTEN_PAIRS]
        print(json.dumps(rows, indent=2))
        return 0

    if sub == "benchmark":
        from .benchmark import run_benchmark
        from .discovery import ForgottenConfig

        cfg = ForgottenConfig(seed=args.seed, sequences=args.sequences,
                              random_runs=args.random_runs, max_steps=args.steps)
        report = run_benchmark(config=cfg)
        payload = report.to_dict()
        _emit(payload, args.out)
        for c in report.cases:
            print(f"  {c.case_id:26} baseline={int(c.baseline_detected)} "
                  f"enhanced={int(c.enhanced_detected)} verified={int(c.enhanced_verified)} "
                  f"control_flagged={int(c.control_flagged)} "
                  f"over_reported={int(c.over_reported)}")
        print(report.verdict_line())
        return 0

    # Everything below needs a target.
    target = _load_target(args)
    if target is None:
        print(json.dumps({"error": "provide --fixture or --target"}, indent=2))
        return 2
    from .discovery import target_model

    model = target_model(target)

    if sub == "assumptions":
        from .assumptions import derive
        from .surface import from_model

        surface = from_model(model)
        registry = derive(surface)
        payload = registry.to_dict()
        _emit(payload, args.out)
        for a in registry.all():
            print(f"  {a.assumption_id}  {a.category:20} {a.subject:24} "
                  f"grounding={a.grounding.value:10} conf={a.confidence:.2f} "
                  f"testable={a.is_testable()}")
        print(registry.summary_line())
        return 0

    if sub == "paths":
        from .paths import discover as discover_paths
        from .surface import from_model

        surface = from_model(model)
        report = discover_paths(surface, target=target)
        payload = report.to_dict()
        _emit(payload, args.out)
        for p in report.paths:
            flag = "*" if p.is_candidate_lead() else " "
            print(f" {flag} {p.path_id:56} kind={p.kind:22} "
                  f"reach={p.reachability.value:11} recon={p.reconciliation.value}")
        print(report.verdict_line())
        return 0

    if sub == "plan":
        from .assumptions import derive
        from .mutations import plan
        from .surface import from_model

        surface = from_model(model)
        registry = derive(surface)
        mp = plan(registry, target, surface)
        payload = mp.to_dict()
        _emit(payload, args.out)
        for e in mp.experiments:
            applicable = e.applicable_env_mutations()
            print(f"  {e.experiment_id:28} {e.category:22} "
                  f"runnable={e.is_runnable()} applicable={applicable}")
        print(mp.verdict_line())
        return 0

    if sub == "discover":
        from .discovery import ForgottenConfig, baseline_discover, discover

        cfg = ForgottenConfig(
            seed=args.seed, sequences=args.sequences, random_runs=args.random_runs,
            max_steps=args.steps, combine=not args.no_combine,
            forgotten_paths=not args.no_paths, verify=not args.no_verify,
            price=not args.no_price,
            in_scope=True if args.in_scope else None,
            scope_reference=args.scope or "",
            authorization_gate_passed=True if args.authorized else None,
            control_factory=_control_factory(args),
        )
        factory = _factory_for(args)
        base = baseline_discover(target, config=cfg)
        report = discover(target, config=cfg, target_factory=factory)
        payload = {"baseline": base, **report.to_dict()}
        _emit(payload, args.out)
        print(f"target={report.target}")
        print(f"baseline: {base['verdict']}")
        if report.registry:
            print(report.registry.summary_line())
        if report.paths:
            print(report.paths.verdict_line())
        if report.plan:
            print(report.plan.verdict_line())
        for v in report.verified():
            print(f"  VERIFIED {v['invariant_id']:34} via={v.get('via', '?'):18} "
                  f"disposition={v['disposition']} "
                  f"sequence={[s['action'] for s in v.get('sequence', [])]}")
        for c in report.candidates():
            print(f"  CANDIDATE {c['invariant_id']:33} mutations={c.get('mutations', [])}")
        print(report.verdict_line())
        return 0

    print(json.dumps({"error": f"unknown subcommand {sub!r}"}, indent=2))
    return 2
