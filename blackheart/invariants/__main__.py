"""Executable entry point for a single counterexample.

This is the module the fuzzer's ``reproduction_command`` points at. Given a
target name, an invariant, a seed and the step budget the sequence was generated
with, it re-runs the fuzzer for exactly that seed, locates the counterexample,
prints its minimised sequence as JSON, and exits non-zero if the invariant does
not actually break. That makes an emitted reproduction command a *test*: it fails
loudly if the finding is stale, so it can be wired straight into CI.

The one-seed fuzz is bounded (a single run), so it does not depend on a stored
sequence and cannot silently drift from the fuzzer that produced the finding.
"""

from __future__ import annotations

import argparse
import json
import sys

from .engine import FuzzConfig, StatefulFuzzer
from .registry import available_targets, make_target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m blackheart.invariants")
    parser.add_argument("--target", choices=available_targets(), required=True)
    parser.add_argument("--invariant", required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument(
        "--generated-steps",
        type=int,
        default=12,
        help="step budget the counterexample was generated with (from FuzzConfig)",
    )
    parser.add_argument("--runs", type=int, default=1, help="number of seeds to try (default 1)")
    args = parser.parse_args(argv)

    cfg = FuzzConfig(
        runs=args.runs, steps_per_run=args.generated_steps, seed=args.seed
    )
    report = StatefulFuzzer(make_target(args.target), cfg).run()
    match = [f for f in report.failures if f.inv_id == args.invariant]
    if not match:
        print(
            f"NOT REPRODUCED: invariant '{args.invariant}' did not break for target "
            f"'{args.target}' over seeds {args.seed}..{args.seed + args.runs - 1}",
            file=sys.stderr,
        )
        return 1

    failure = match[0]
    print(
        json.dumps(
            {
                "target": args.target,
                "invariant": failure.inv_id,
                "seed": failure.seed,
                "reproduced": bool(failure.reproducible),
                "reachable_by_attacker": bool(failure.reachable_by_attacker),
                "minimal_sequence": [s.to_dict() for s in failure.minimal_sequence],
                "observed": failure.observed,
            },
            indent=2,
            default=str,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
