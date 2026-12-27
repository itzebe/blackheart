"""State the negative as a bounded theorem -- and refute it at the next bound.

The bar: at bound 2 the inflation attack has no witness, so the theorem is
NO_ATTACK and says which alphabet it covered; at bound 3 the same theorem is
refuted with the sequence. A theorem that is only ever true is not a theorem.
"""

from __future__ import annotations

import pytest

from blackheart.adversary.prove import ATTACK, NO_ATTACK, UNKNOWN, prove_no_attack
from blackheart.invariants.registry import make_target


def test_a_bounded_negative_is_a_theorem_with_its_model():
    theorem = prove_no_attack(make_target("vulnerable"), "organized", depth=2,
                              max_sequences=50_000)
    assert theorem.verdict == NO_ATTACK
    statement = theorem.statement()
    assert "NO ATTACK" in statement
    assert "theorem about the model" in statement
    assert theorem.alphabet > 0
    assert theorem.sequences > 0


def test_the_next_bound_refutes_the_theorem_with_the_sequence():
    theorem = prove_no_attack(make_target("vulnerable"), "organized", depth=3,
                              max_sequences=200_000)
    assert theorem.verdict == ATTACK
    assert theorem.witness is not None
    assert len(theorem.witness["sequence"]) == 3
    assert "ATTACK" in theorem.statement()


def test_the_guarded_twin_has_no_witness_at_the_same_bound():
    theorem = prove_no_attack(make_target("safe"), "organized", depth=3,
                              max_sequences=200_000)
    assert theorem.verdict == NO_ATTACK


def test_an_unknown_profile_is_named_not_guessed():
    theorem = prove_no_attack(make_target("vulnerable"), "not-a-profile", depth=2)
    assert theorem.verdict == UNKNOWN
    assert "unknown adversary profile" in theorem.reason


def test_a_truncated_space_is_not_a_theorem():
    theorem = prove_no_attack(make_target("vulnerable"), "organized", depth=3,
                              max_sequences=10)
    assert theorem.verdict == UNKNOWN
    assert "not exhaustively" in theorem.reason


def test_the_cli_states_the_theorem_and_a_refutation_is_a_decision(capsys):
    from blackheart.cli import main

    assert main(["adversary", "prove", "--target", "vulnerable",
                 "--profile", "organized", "--depth", "2"]) == 0
    assert "NO ATTACK" in capsys.readouterr().out
    assert main(["adversary", "prove", "--target", "vulnerable",
                 "--profile", "organized", "--depth", "3"]) == 0
    assert "ATTACK" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exit_info:
        main(["adversary", "prove", "--target", "vulnerable",
              "--profile", "not-a-profile"])
    assert exit_info.value.code == 2
