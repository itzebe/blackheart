"""A crashed certifier resumes without losing or duplicating a witness.

The checkpoint saves the frontier as replayable paths (states are rebuilt, never
serialised) plus the visited-state keys. A resumed run must find the same witness
an uninterrupted run finds, and a completed checkpoint must answer without
searching again.
"""

from __future__ import annotations

import json

from blackheart.discovery.certify import certify_exhaustive
from blackheart.discovery.corpus import corpus as corpus_fn
from blackheart.discovery.heldout import holdout_cases


def _target(case_id: str):
    by_id = {c.case_id: c for c in corpus_fn()}
    by_id.update({c.case_id: c for c in holdout_cases()})
    return by_id[case_id].vulnerable()


def _shape(cert) -> list[tuple]:
    return [(s.action, s.actor, tuple(sorted(s.params.items()))) for s in cert.witness]


def test_a_crashed_run_resumes_to_the_same_witness(tmp_path):
    target = _target("H01-reentrancy-dao")
    full = certify_exhaustive(target, max_depth=4)
    assert full.proven and full.explored > 10

    ckpt = tmp_path / "certify.json"
    stopped = certify_exhaustive(target, max_depth=4, max_states=10,
                                 checkpoint=ckpt, checkpoint_every=1)
    assert not stopped.proven, "the run should have stopped on its budget"
    assert ckpt.exists()

    resumed = certify_exhaustive(target, max_depth=4, max_states=100_000,
                                 checkpoint=ckpt, resume=True, checkpoint_every=1)
    assert resumed.proven and resumed.reproducible
    assert _shape(resumed) == _shape(full), "resume changed which witness was found"


def test_a_completed_checkpoint_answers_without_searching_again(tmp_path):
    target = _target("H01-reentrancy-dao")
    ckpt = tmp_path / "done.json"
    first = certify_exhaustive(target, max_depth=4, checkpoint=ckpt, checkpoint_every=1)
    assert first.proven

    again = certify_exhaustive(target, max_depth=4, checkpoint=ckpt, resume=True)
    assert again.proven
    assert again.explored == first.explored
    assert _shape(again) == _shape(first)


def test_a_checkpoint_for_another_target_is_not_trusted(tmp_path):
    ckpt = tmp_path / "other.json"
    certify_exhaustive(_target("H06-rounding-up"), max_depth=4,
                       checkpoint=ckpt, checkpoint_every=1)
    payload = json.loads(ckpt.read_text())
    payload["target"] = "SomeOtherTarget"
    ckpt.write_text(json.dumps(payload))

    # A mismatched checkpoint starts fresh; it never returns the other target's
    # witness as if it were this target's.
    cert = certify_exhaustive(_target("H01-reentrancy-dao"), max_depth=4,
                              checkpoint=ckpt, resume=True, checkpoint_every=1)
    assert cert.proven
    assert cert.target != "SomeOtherTarget"
