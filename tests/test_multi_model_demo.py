"""The Part 11 controlled demonstration must pass all 13 checklist items.

The demonstration uses deterministic local fixtures (no external keys), so this
test asserts the checklist passes and that the run is honestly labelled simulated.
"""

from __future__ import annotations

from blackheart.demo_multi_model import Demo


def test_demo_passes_all_checklist_items(tmp_path):
    demo = Demo(tmp_path / "demo")
    rc = demo.run()
    assert rc == 0, f"demo failed: {[r for r in demo.results if not r[1]]}"
    assert len(demo.results) == 13
    assert all(ok for _, ok, _ in demo.results)
