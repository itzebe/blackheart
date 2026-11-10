"""The ``blackheart`` command-line interface.

Standard library only, so it runs in any sandbox without installation.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, paths, toolchain, doctor as _doctor
from . import objectives as _objectives
from . import attack_chains as _chains
from . import authz as _authz
from . import ledger as _ledger
from . import findings as _findings
from . import report as _report
from . import rewards as _rewards
from . import github_actions as _gha


def cmd_doctor(args) -> int:
    print(_doctor.report())
    return 0


def cmd_tools_check(args) -> int:
    tools = toolchain.load_registry()
    results = toolchain.check_all(tools, deep=args.deep)
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        print(toolchain.render_table(results))
        print()
        counts = toolchain.summary(results)
        print("Summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if args.require_functional:
        ok = all(r.state == toolchain.FUNCTIONALLY_VERIFIED for r in results
                 if r.tool.category != "base")
        return 0 if ok else 1
    return 0


def cmd_tools_registry(args) -> int:
    print(toolchain.dump_registry(), end="")
    return 0


def cmd_objectives(args) -> int:
    eps = [e for e in (args.entry_point or [])]
    objs = _objectives.generate(args.target, categories=args.category, entry_points=eps)
    if args.json:
        print(_objectives.to_json(objs))
    else:
        print(_objectives.render(objs))
    return 0


def cmd_chains(args) -> int:
    cs = _chains.generate(args.objective)
    if args.json:
        print(_chains.to_json(cs))
    else:
        print(_chains.render(cs))
    return 0


def cmd_authz_list(args) -> int:
    programs = _authz.list_programs()
    print("\n".join(programs) if programs else "(no programs recorded)")
    return 0


def cmd_authz_show(args) -> int:
    p = _authz.load_program(args.program)
    if p is None:
        print(f"no program record '{args.program}'", file=sys.stderr)
        return 1
    print(json.dumps(p.to_dict(), indent=2))
    return 0


def cmd_authz_check(args) -> int:
    p = _authz.load_program(args.program)
    if p is None:
        print(f"no program record '{args.program}'", file=sys.stderr)
        return 2
    decision = _authz.gate(p, args.asset, action=args.action)
    print(json.dumps(decision.to_dict(), indent=2))
    return 0 if decision.allowed else 1


def cmd_authz_record(args) -> int:
    p = _authz.load_program(args.program)
    if p is None:
        p = _authz.Program(name=args.program)
    if args.active:
        p.active = True
    if args.safe_harbor:
        p.safe_harbor = True
    if args.poc_required:
        p.poc_required = True
    if args.eligible:
        p.researcher_eligible = True
    if args.payout:
        p.payout_available = True
    if args.url:
        p.url = args.url
    if args.platform:
        p.platform = args.platform
    if args.rules:
        p.testing_rules = args.rules
    if args.asset:
        for spec in args.asset:
            # format: identifier:CLASSIFICATION[:kind]
            parts = spec.split(":")
            ident = parts[0]
            classification = parts[1] if len(parts) > 1 else _authz.UNKNOWN
            kind = parts[2] if len(parts) > 2 else ""
            existing = p.asset(ident)
            if existing:
                existing.classification = classification
                existing.kind = kind or existing.kind
            else:
                p.assets.append(_authz.Asset(ident, classification, kind))
    path = _authz.save_program(p)
    print(f"recorded program '{p.name}' -> {path}")
    return 0


def cmd_new(args) -> int:
    d = _ledger.init_engagement(args.name, meta={"target": args.target or ""})
    print(f"engagement '{args.name}' at {d}")
    return 0


def cmd_hypothesis_add(args) -> int:
    h = _ledger.Hypothesis(
        id=args.id, statement=args.statement,
        objective_id=args.objective or "", chain_id=args.chain or "",
        status=args.status,
    )
    _ledger.record_hypothesis(args.engagement, h)
    print(f"recorded hypothesis {args.id} ({args.status})")
    return 0


def cmd_hypothesis_list(args) -> int:
    for h in _ledger.read_hypotheses(args.engagement):
        print(f"[{h['id']}] {h['status']:<10} {h['statement']}")
    return 0


def cmd_evidence_add(args) -> int:
    rec = _ledger.add_evidence(args.engagement, args.path, note=args.note)
    print(json.dumps(rec, indent=2))
    return 0


def cmd_evidence_verify(args) -> int:
    rows = _ledger.verify_evidence(args.engagement)
    bad = [r for r in rows if r["status"] != "OK"]
    for r in rows:
        print(f"{r['status']:<9} {r['file']}")
    return 1 if bad else 0


def cmd_report(args) -> int:
    data = json.loads(open(args.finding).read())
    f = _findings.Finding.from_dict(data)
    f = _findings.evaluate(f)
    try:
        text = _report.generate(f, scope_ref=data.get("scope_ref", ""))
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    out = paths.engagement_dir(args.engagement) / f"report-{f.id}.md"
    out.write_text(text)
    print(f"wrote {out}")
    return 0


def cmd_reward_programs(args) -> int:
    ids = _rewards.list_programs()
    if args.json:
        print(json.dumps(ids, indent=2))
    else:
        for pid in ids:
            p = _rewards.load_program(pid)
            print(f"{pid:<20} {p.name}")
    return 0


def cmd_reward_estimate(args) -> int:
    p = _rewards.load_program(args.program)
    if p is None:
        print(f"no reward program record '{args.program}'", file=sys.stderr)
        return 2
    r = _rewards.estimate(p, args.category, args.tier,
                          quality=args.quality, submitted_on=args.submitted_on)
    if args.json:
        print(json.dumps(r, indent=2))
    else:
        print(_rewards.render_estimate(r))
    return 0 if r["total"] != _rewards.UNKNOWN else 1


def cmd_gha_analyze(args) -> int:
    root = Path(args.path)
    if root.is_file():
        cands = _gha.analyze_file(root)
    else:
        cands = _gha.analyze_tree(root)
    if args.min_severity:
        order = ["informational", "low", "medium", "high", "critical"]
        floor = order.index(args.min_severity)
        cands = [c for c in cands if order.index(c.severity) >= floor]
    if args.json:
        print(_gha.to_json(cands))
    else:
        print(_gha.render(cands))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="blackheart",
                                description="BLACKHEART — adversarial exploit engine")
    p.add_argument("--version", action="version", version=f"blackheart {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("doctor", help="environment and readiness report")
    sp.set_defaults(func=cmd_doctor)

    t = sub.add_parser("tools", help="toolchain operations")
    ts = t.add_subparsers(dest="tools_cmd", required=True)
    tc = ts.add_parser("check", help="verify tools")
    tc.add_argument("--deep", action="store_true", help="run a functional workload")
    tc.add_argument("--json", action="store_true")
    tc.add_argument("--require-functional", action="store_true")
    tc.set_defaults(func=cmd_tools_check)
    tr = ts.add_parser("registry", help="print the default registry JSON")
    tr.set_defaults(func=cmd_tools_registry)

    o = sub.add_parser("objectives", help="generate attacker objectives")
    o.add_argument("target")
    o.add_argument("--category", action="append")
    o.add_argument("--entry-point", action="append")
    o.add_argument("--json", action="store_true")
    o.set_defaults(func=cmd_objectives)

    c = sub.add_parser("chains", help="generate attack-chain hypotheses")
    c.add_argument("--objective", action="append")
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_chains)

    a = sub.add_parser("authz", help="authorization gate")
    asub = a.add_subparsers(dest="authz_cmd", required=True)
    al = asub.add_parser("list"); al.set_defaults(func=cmd_authz_list)
    ash = asub.add_parser("show"); ash.add_argument("program"); ash.set_defaults(func=cmd_authz_show)
    ac = asub.add_parser("check")
    ac.add_argument("program"); ac.add_argument("asset")
    ac.add_argument("--action", default="active", choices=["active", "passive"])
    ac.set_defaults(func=cmd_authz_check)
    ar = asub.add_parser("record")
    ar.add_argument("program")
    ar.add_argument("--active", action="store_true")
    ar.add_argument("--safe-harbor", action="store_true", dest="safe_harbor")
    ar.add_argument("--poc-required", action="store_true", dest="poc_required")
    ar.add_argument("--eligible", action="store_true")
    ar.add_argument("--payout", action="store_true")
    ar.add_argument("--url"); ar.add_argument("--platform"); ar.add_argument("--rules")
    ar.add_argument("--asset", action="append", help="identifier:CLASSIFICATION[:kind]")
    ar.set_defaults(func=cmd_authz_record)

    n = sub.add_parser("new", help="scaffold a new engagement")
    n.add_argument("name"); n.add_argument("--target", default="")
    n.set_defaults(func=cmd_new)

    h = sub.add_parser("hypothesis", help="hypothesis database")
    hsub = h.add_subparsers(dest="hyp_cmd", required=True)
    ha = hsub.add_parser("add")
    ha.add_argument("engagement"); ha.add_argument("id"); ha.add_argument("statement")
    ha.add_argument("--objective", default=""); ha.add_argument("--chain", default="")
    ha.add_argument("--status", default="open")
    ha.set_defaults(func=cmd_hypothesis_add)
    hl = hsub.add_parser("list")
    hl.add_argument("engagement"); hl.set_defaults(func=cmd_hypothesis_list)

    e = sub.add_parser("evidence", help="evidence index")
    esub = e.add_subparsers(dest="ev_cmd", required=True)
    ea = esub.add_parser("add")
    ea.add_argument("engagement"); ea.add_argument("path"); ea.add_argument("--note", default="")
    ea.set_defaults(func=cmd_evidence_add)
    ev = esub.add_parser("verify")
    ev.add_argument("engagement"); ev.set_defaults(func=cmd_evidence_verify)

    r = sub.add_parser("report", help="render a submission report from a finding JSON")
    r.add_argument("engagement"); r.add_argument("finding")
    r.set_defaults(func=cmd_report)

    rw = sub.add_parser("reward", help="reward estimation (never a guarantee)")
    rwsub = rw.add_subparsers(dest="reward_cmd", required=True)
    rwp = rwsub.add_parser("programs", help="list registered reward programs")
    rwp.add_argument("--json", action="store_true")
    rwp.set_defaults(func=cmd_reward_programs)
    rwe = rwsub.add_parser("estimate", help="estimate a reward for a category/tier/quality")
    rwe.add_argument("program"); rwe.add_argument("category"); rwe.add_argument("tier")
    rwe.add_argument("--quality", default="good", choices=["low", "good", "exceptional"])
    rwe.add_argument("--submitted-on", dest="submitted_on", default=None)
    rwe.add_argument("--json", action="store_true")
    rwe.set_defaults(func=cmd_reward_estimate)

    g = sub.add_parser("gh-actions", help="GitHub Actions supply-chain analysis")
    gsub = g.add_subparsers(dest="gha_cmd", required=True)
    ga = gsub.add_parser("analyze", help="analyse a workflow file or a repository tree")
    ga.add_argument("path")
    ga.add_argument("--min-severity", dest="min_severity", default=None,
                    choices=["informational", "low", "medium", "high", "critical"])
    ga.add_argument("--json", action="store_true")
    ga.set_defaults(func=cmd_gha_analyze)

    return p


def main(argv: list[str] | None = None) -> int:
    paths.ensure_layout()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
