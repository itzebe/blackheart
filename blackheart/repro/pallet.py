"""Render a runnable, model-level reproduction of a pallet witness.

The reproduction is a standalone Python script: it rebuilds the same
``PalletTarget`` from the source, applies the witness steps, and asserts the
invariant is broken. It is a **model-level** reproduction, not a ``cargo test``:
it proves the accounting shape the synthesiser recovered, not the chain.
"""

from __future__ import annotations


def render_pallet_repro(source_path: str, sequence: list[dict],
                        invariant_id: str) -> str:
    """A self-contained script that replays ``sequence`` against the pallet model."""
    return f'''"""Model-level reproduction of {invariant_id} on {source_path}.

Rebuilds the same PalletTarget and applies the witness steps. This is a
model-level reproduction, not a cargo test: it proves the accounting shape, not
the chain. Run it with the BLACKHEART package on PYTHONPATH:

    PYTHONPATH=/path/to/blackheart python3 this_file.py
"""

from blackheart.ingest.rust import ingest_rust
from blackheart.ingest.rust_synth import synthesize_pallet

SOURCE = {source_path!r}
INVARIANT = {invariant_id!r}
STEPS = {sequence!r}


def main() -> int:
    target = synthesize_pallet(ingest_rust(SOURCE)).target
    if target is None:
        print("UNMODELLED: the pallet has no Total/Balances accounting shape")
        return 2
    state = target.reset()
    for step in STEPS:
        target.step(state, step["action"], step["actor"],
                    dict(step.get("params") or {{}}))
    broken = [i for i in target.invariants()
              if i.inv_id == INVARIANT and i.evaluate(state) is False]
    if not broken:
        print(f"NOT REPRODUCED: {{INVARIANT}} holds after the sequence")
        return 1
    print(f"REPRODUCED: {{INVARIANT}} broken after {{len(STEPS)}} step(s)")
    print(target.snapshot(state))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
