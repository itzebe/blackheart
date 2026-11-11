"""CLI commands for the multi-model intelligence layer (mission Part 10).

Kept in a separate module so ``blackheart/cli.py`` stays readable; ``cli.py``
imports these handlers and registers the parsers. Every command prints only what
it actually computed -- no secrets, no fabricated providers -- and clearly labels
simulated results as simulated.

Commands:
    models list / health / benchmark / route / usage / gate-a
    research evaluate / learn / memory / improve
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evolve import (
    EvolvingMemory,
    FixtureRunner,
    ModelBenchmark,
    ResearchPipeline,
    RoutingBenchmark,
    SelfImprovementEngine,
    compare,
)
from .evolve.improve import (
    SPEED_VS_QUALITY_SCENARIO,
    materialize,
    plan_branch,
    routing_benchmark_from_scores,
)
from .llm import (
    LLMClient,
    ModelRouter,
    PROVIDERS,
    load_config,
)
from .llm.accounting import Budget, UsageLedger
from .llm.models import DataClassification
from .llm.routing import ROLE_REQUIREMENTS

DEFAULT_EVOLVE_DIR = "research/private/evolve"


# --------------------------------------------------------------------------- #
# models
# --------------------------------------------------------------------------- #

def cmd_models_list(args: argparse.Namespace) -> int:
    cfg = load_config()
    client = LLMClient(cfg)
    available = {s.name for s in client.available_providers()}
    rows = []
    for spec in PROVIDERS:
        models = cfg.models_for(spec)
        rows.append({
            "provider": spec.name,
            "configured": cfg.is_configured(spec),
            "available": spec.name in available,
            "free": spec.free,
            "env_key": spec.env_key or "(none)",
            "models": models,
            "free_tier": spec.free_tier,
            "docs": spec.docs_url,
        })
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{'provider':12} {'config':7} {'free':5} {'models':6} env_key")
    for r in rows:
        print(f"  {r['provider']:10} {str(r['configured']):7} {str(r['free']):5} "
              f"{len(r['models']):<6} {r['env_key']}")
    print(f"\nmode={cfg.mode} local_only={cfg.local_only} "
          f"configured={sum(r['configured'] for r in rows)}")
    if args.verbose:
        print()
        for r in rows:
            print(f"  {r['provider']}: {r['free_tier']}")
    print("\nnote: free-tier limits are the provider's own published limits and may "
          "change; no quota here is unlimited.")
    return 0


def cmd_models_health(args: argparse.Namespace) -> int:
    cfg = load_config()
    client = LLMClient(cfg)
    statuses = client.health(include_unconfigured=True)
    payload = [s.to_dict() for s in statuses]
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"{'provider':12} {'configured':10} {'available':9} detail")
    for s in statuses:
        print(f"  {s.provider:10} {str(s.configured):10} {str(s.available):9} {s.detail}")
    configured = [s for s in statuses if s.configured]
    print(f"\n{len(configured)} provider(s) configured; "
          f"{sum(1 for s in configured if s.available)} reachable")
    print("Providers that are not configured are simply absent; the layer runs in "
          "zero-provider mode without them.")
    return 0


def _benchmark_runners(cfg, *, real: bool) -> dict:
    runners: dict = {}
    # A deterministic local fixture so the command always produces a comparison.
    runners["simulated-strong"] = FixtureRunner("simulated-strong", 0.95)
    runners["simulated-weak"] = FixtureRunner("simulated-weak", 0.35)
    if real:
        from .evolve import ClientRunner

        client = LLMClient(cfg, allow_simulation=False)
        for spec in client.available_providers():
            if spec.name == "local":
                continue
            runners[f"{spec.name}"] = ClientRunner(client, provider=spec.name)
    return runners


def cmd_models_benchmark(args: argparse.Namespace) -> int:
    cfg = load_config()
    if args.real and not cfg.external_providers_allowed():
        print("refusing --real: local_only/local mode forbids external calls", file=sys.stderr)
        return 2
    runners = _benchmark_runners(cfg, real=args.real)
    bench = ModelBenchmark()
    scores = [bench.evaluate(r, name=name) for name, r in runners.items()]
    ranked = compare(scores)
    payload = [s.to_dict() for s in ranked]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"{'model':18} {'sim':5} {'prec':6} {'fp_rate':8} {'dup':6} {'gate':6} {'lat_s':7}")
    for s in ranked:
        d = s.to_dict()
        print(f"  {s.model:16} {str(s.simulated):5} {d['hypothesis_precision']:<6} "
              f"{d['false_positive_rate']:<8} {d['duplicate_detection']:<6} "
              f"{d['security_gate_compliance']:<6} {d['mean_latency_s']:<7}")
    any_real = any(not s.simulated for s in scores)
    print(f"\n{len(scores)} model(s) evaluated on {len(bench.corpus)} tasks; "
          f"real model calls: {'yes' if any_real else 'NONE (all simulated fixtures)'}")
    # Regression check against a stored baseline, if present.
    baseline_path = Path(args.baseline) if args.baseline else None
    if baseline_path and baseline_path.exists():
        base = json.loads(baseline_path.read_text(encoding="utf-8"))
        print(f"\nbaseline present at {baseline_path} "
              f"(top: {base[0]['model'] if base else 'n/a'})")
    elif baseline_path:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\nwrote baseline -> {baseline_path}")
    return 0


def cmd_models_route(args: argparse.Namespace) -> int:
    cfg = load_config()
    router = ModelRouter(cfg)
    classification = DataClassification.coerce(args.classification)
    if args.role:
        explain = router.explain(args.role, classification=classification)
        print(json.dumps(explain, indent=2))
        return 0
    print(f"{'role':34} chosen")
    for role in sorted(ROLE_REQUIREMENTS):
        d = router.route(role, classification=classification)
        tag = " [simulated]" if d.simulated else ""
        print(f"  {role:32} {d.provider}/{d.model}{tag}")
    print(f"\nclassification={classification.value}; "
          "a role with no real provider falls back to the deterministic simulation.")
    return 0


def cmd_models_gate_a(args: argparse.Namespace) -> int:
    from .llm.gate_a import run_gate_a

    report = run_gate_a(workdir=str(Path(args.dir)))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report.to_dict(), indent=2))
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    print(f"Gate A status: {report.status()}")
    creds = ", ".join(f"{k}={'present' if v else 'absent'}"
                      for k, v in report.credentials.items())
    print(f"credentials: {creds}")
    print(f"generated_at: {report.generated_at}")
    for label, checks in (("live (REAL)", report.live),
                          ("failure battery", report.failures),
                          ("fallback battery", report.fallbacks),
                          ("retry", report.retry),
                          ("secret egress", report.secrets)):
        if not checks:
            print(f"\n{label}: (not run -- live probes need both credentials)")
            continue
        print(f"\n{label}:")
        for c in checks:
            print(f"  [{'PASS' if c.ok else 'FAIL'}] {c.name} [{c.evidence}] {c.detail}")
    d = report.disagreement
    print(f"\ndisagreement: {d['evidence']} tasks={d['tasks']} "
          f"disagreements={d['disagreements']}")
    print(f"  {d['note']}")
    if args.out:
        print(f"\nreport written to {args.out}")
    return 0


def cmd_models_usage(args: argparse.Namespace) -> int:
    ledger = UsageLedger(args.ledger)
    summary = ledger.summary()
    budgets = {
        spec.name: Budget().to_dict() for spec in PROVIDERS if spec.name != "local"
    }
    if args.json:
        print(json.dumps({"usage": summary, "budgets": budgets}, indent=2))
        return 0
    print(f"requests: {summary['total_requests']} "
          f"(real={summary['real_requests']} simulated={summary['simulated_requests']})")
    for provider, p in sorted(summary["providers"].items()):
        print(f"  {provider:12} req={p['requests']:<4} ok={p['ok']:<4} fail={p['failed']:<3} "
              f"tokens={p['total_tokens']:<8} mean_lat={round(p['latency_s'] / max(1, p['requests']), 4)}s")
        if p["errors"]:
            print(f"       errors: {p['errors']}")
    if not summary["providers"]:
        print("  (no usage recorded yet)")
    print("\nbudgets are conservative per-provider guards, below the free tier by default.")
    return 0


# --------------------------------------------------------------------------- #
# research (evolving memory + evaluation + improvement)
# --------------------------------------------------------------------------- #

def _evolve_pipeline(args: argparse.Namespace) -> ResearchPipeline:
    workdir = Path(getattr(args, "dir", DEFAULT_EVOLVE_DIR))
    return ResearchPipeline(workdir=workdir)


def cmd_research_memory(args: argparse.Namespace) -> int:
    mem = EvolvingMemory(args.dir, args.engagement)
    if args.action == "summary":
        print(json.dumps(mem.summary(), indent=2))
        return 0
    if args.action == "integrity":
        print(json.dumps(mem.verify_integrity(), indent=2))
        return 0
    if args.action == "export":
        text = mem.export_markdown()
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0
    if args.action == "search":
        result = mem.retrieve(target=args.target or "", vulnerability_class=args.vclass or "",
                              text=args.text or "", current_revision=args.revision or None)
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    print(f"unknown memory action {args.action!r}", file=sys.stderr)
    return 2


def cmd_research_evaluate(args: argparse.Namespace) -> int:
    """Evaluate research quality: benchmark models AND run a controlled cycle."""
    cfg = load_config()
    pipe = _evolve_pipeline(args)
    # 1. Model benchmark -> feeds routing.
    runners = _benchmark_runners(cfg, real=args.real)
    ranked = pipe.benchmark(runners)
    print("MODEL BENCHMARK (identical corpus):")
    for s in ranked:
        d = s.to_dict()
        print(f"  {s.model:18} precision={d['hypothesis_precision']:<6} "
              f"fp_rate={d['false_positive_rate']:<6} gate={d['security_gate_compliance']:<6} "
              f"sim={'yes' if s.simulated else 'no'}")

    # 2. Controlled research cycle on a local target.
    from .evolve import LocalReproducer

    repro = LocalReproducer(runs=args.runs, steps=args.steps, seed=args.seed,
                            evidence_root=str(Path(args.dir) / "evidence"))
    context = (
        "name: VaultNoOracle\nkind: smart-contract\nassets: [shares, funds]\n"
        "entry_points: [deposit(uint256), redeem(uint256)]\n"
        "notes: ERC4626 share accounting; first-depositor inflation surface"
    )
    report = pipe.cycle(target=args.target, target_context=context,
                        target_revision=args.revision or "local-fixture",
                        authorization_ref="local://fixture", scope_reference="local-fixture",
                        in_scope=True, authorization_gate_passed=True, duplicate_known=False,
                        reproducer=repro)
    print(f"\nCONTROLLED CYCLE target={args.target} verdict={report.verdict} "
          f"simulated={'yes' if report.simulated else 'no'} "
          f"independent_models={'yes' if report.independent_models else 'no'}")
    print(f"  hypotheses={len(report.run['hypotheses'])} "
          f"reproductions={sum(1 for r in report.run['reproductions'] if r['reproduced'])}")
    for reason in report.run["reasons"]:
        print(f"  reason: {reason}")
    print(f"\nmemory: {json.dumps(pipe.memory_summary())}")
    print(f"usage:  {json.dumps(pipe.usage()['total_requests'])} requests")
    if args.out:
        Path(args.out).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        print(f"wrote {args.out}")
    return 0


def cmd_research_learn(args: argparse.Namespace) -> int:
    """Self-improvement evaluation: does a routing change improve the benchmark?

    Runs two clearly-separated evaluations:

      * the REAL routing benchmark built from the model benchmark just measured
        (labelled ``measured``), and
      * the declared speed-vs-quality policy scenario, which is a *declared test
        input* (not a measured result) used to demonstrate the improvement.
    """
    cfg = load_config()
    pipe = _evolve_pipeline(args)
    runners = _benchmark_runners(cfg, real=args.real)
    ranked = pipe.benchmark(runners)
    engine = SelfImprovementEngine(memory=pipe.memory)
    improvement = engine.propose_measured_priority()

    weak = engine.identify_weak_stages(ranked)
    print("WEAK STAGES:")
    for w in weak or [{"note": "none identified on this corpus"}]:
        print(f"  {w}")

    real_bench = routing_benchmark_from_scores(ranked)
    real_verdict = engine.evaluate(improvement, real_bench)
    print("\nROUTING BENCHMARK on the measured models:")
    print(f"  baseline:    {json.dumps({k: real_verdict.before.get(k) for k in ('top1','roles','top1_accuracy','mean_regret')})}")
    print(f"  improvement: {json.dumps({k: real_verdict.after.get(k) for k in ('top1','roles','top1_accuracy','mean_regret')})}")
    print(f"  accepted={real_verdict.accepted}: {real_verdict.reasons[-1]}")

    declared = RoutingBenchmark(measured=SPEED_VS_QUALITY_SCENARIO["measured"],
                                latency=SPEED_VS_QUALITY_SCENARIO["latency"])
    declared_verdict = engine.evaluate(improvement, declared)
    print("\nROUTING BENCHMARK on the declared speed-vs-quality policy scenario "
          "(declared inputs, not measured models):")
    print(f"  baseline:    {json.dumps({k: declared_verdict.before.get(k) for k in ('top1','roles','top1_accuracy','mean_regret')})}")
    print(f"  improvement: {json.dumps({k: declared_verdict.after.get(k) for k in ('top1','roles','top1_accuracy','mean_regret')})}")
    print(f"  accepted={declared_verdict.accepted}: {declared_verdict.reasons[-1]}")

    accepted = real_verdict.accepted or declared_verdict.accepted
    if args.out and accepted:
        chosen = real_verdict if real_verdict.accepted else declared_verdict
        path = materialize(plan_branch(improvement, chosen), args.out)
        print(f"\nwrote regression test -> {path}")
    return 0 if accepted else 1


def cmd_research_improve(args: argparse.Namespace) -> int:
    """Run the self-improvement loop and print the (non-pushed) branch plan."""
    cfg = load_config()
    pipe = _evolve_pipeline(args)
    runners = _benchmark_runners(cfg, real=args.real)
    ranked = pipe.benchmark(runners)
    engine = SelfImprovementEngine(memory=pipe.memory)
    improvement = engine.propose_measured_priority()

    # Refuse anything that touches a protected module.
    if improvement.touches_protected():
        print("REFUSED: improvement touches a protected safety module", file=sys.stderr)
        return 2

    real_verdict = engine.evaluate(improvement, routing_benchmark_from_scores(ranked))
    declared_verdict = engine.evaluate(improvement, RoutingBenchmark(
        measured=SPEED_VS_QUALITY_SCENARIO["measured"],
        latency=SPEED_VS_QUALITY_SCENARIO["latency"]))
    verdict = real_verdict if real_verdict.accepted else declared_verdict
    plan = plan_branch(improvement, verdict)

    print(json.dumps({
        "accepted": verdict.accepted,
        "reasons": verdict.reasons,
        "measured_benchmark": {"accepted": real_verdict.accepted, "reasons": real_verdict.reasons},
        "declared_scenario": {"accepted": declared_verdict.accepted,
                              "reasons": declared_verdict.reasons},
        "plan": {k: v for k, v in plan.items() if k != "regression_test"},
    }, indent=2))
    print(f"\nregression test ({len(plan['regression_test'])} chars) and branch plan prepared; "
          "push is NEVER automatic (mission Part 12).")
    if args.out:
        path = materialize(plan, args.out)
        print(f"wrote {path} and improvement.json")
    if args.create_branch:
        from .evolve.improve import create_branch

        result = create_branch(args.repo, plan, run=True)
        print(json.dumps(result, indent=2))
    return 0 if verdict.accepted else 1


# --------------------------------------------------------------------------- #
# Parser registration (called from cli.build_parser)
# --------------------------------------------------------------------------- #

def register_parsers(sub) -> None:
    m = sub.add_parser("models", help="provider-independent model layer")
    msub = m.add_subparsers(dest="sub", required=True)

    ml = msub.add_parser("list", help="list providers and models")
    ml.add_argument("--json", action="store_true")
    ml.add_argument("--verbose", action="store_true", help="show free-tier notes")
    ml.set_defaults(func=cmd_models_list)

    mh = msub.add_parser("health", help="provider health / configured status")
    mh.add_argument("--json", action="store_true")
    mh.set_defaults(func=cmd_models_health)

    mb = msub.add_parser("benchmark", help="benchmark models on the research corpus")
    mb.add_argument("--real", action="store_true",
                    help="also benchmark configured providers (sends requests)")
    mb.add_argument("--baseline", default="research/private/evolve/benchmark-baseline.json")
    mb.add_argument("--out")
    mb.set_defaults(func=cmd_models_benchmark)

    mr = msub.add_parser("route", help="show routing decisions and why")
    mr.add_argument("--role", help="explain one role in detail")
    mr.add_argument("--classification", default="internal",
                    choices=["public", "internal", "private"])
    mr.set_defaults(func=cmd_models_route)

    mu = msub.add_parser("usage", help="token/request accounting and budgets")
    mu.add_argument("--ledger", default=str(Path(DEFAULT_EVOLVE_DIR) / "usage.jsonl"))
    mu.add_argument("--json", action="store_true")
    mu.set_defaults(func=cmd_models_usage)

    ga = msub.add_parser("gate-a", help="Gate A: verify two real providers + safety")
    ga.add_argument("--dir", default="research/private/gate-a")
    ga.add_argument("--out")
    ga.add_argument("--json", action="store_true")
    ga.set_defaults(func=cmd_models_gate_a)

    # -- research additions (extend the existing `research` group in cli.py) -- #
    return None


def register_research_subcommands(research_sub) -> None:
    """Add the evolving-research subcommands to the existing `research` group."""
    ev = research_sub.add_parser("evaluate", help="evaluate model + research quality")
    ev.add_argument("--dir", default=DEFAULT_EVOLVE_DIR)
    ev.add_argument("--target", default="VaultNoOracle")
    ev.add_argument("--revision", default="")
    ev.add_argument("--runs", type=int, default=400)
    ev.add_argument("--steps", type=int, default=10)
    ev.add_argument("--seed", type=int, default=0)
    ev.add_argument("--real", action="store_true")
    ev.add_argument("--out")
    ev.set_defaults(func=cmd_research_evaluate)

    ln = research_sub.add_parser("learn", help="benchmark a routing improvement")
    ln.add_argument("--dir", default=DEFAULT_EVOLVE_DIR)
    ln.add_argument("--real", action="store_true")
    ln.add_argument("--out")
    ln.set_defaults(func=cmd_research_learn)

    mem = research_sub.add_parser("memory", help="evolving research memory")
    mem.add_argument("--dir", default=DEFAULT_EVOLVE_DIR)
    mem.add_argument("--engagement", default="research")
    mem.add_argument("--target", default="")
    mem.add_argument("--vclass", default="")
    mem.add_argument("--text", default="")
    mem.add_argument("--revision", default="")
    mem.add_argument("--out")
    mem.add_argument("action", choices=["summary", "search", "export", "integrity"],
                     nargs="?", default="summary")
    mem.set_defaults(func=cmd_research_memory)

    imp = research_sub.add_parser("improve", help="run the self-improvement loop")
    imp.add_argument("--dir", default=DEFAULT_EVOLVE_DIR)
    imp.add_argument("--real", action="store_true")
    imp.add_argument("--out")
    imp.add_argument("--repo", default=".")
    imp.add_argument("--create-branch", action="store_true",
                     help="create the local improvement branch (never pushes)")
    imp.set_defaults(func=cmd_research_improve)
    return None
