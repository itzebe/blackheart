"""The Move adapter compiles and runs a reproduction with ``aptos move test``.

The vulnerable twin credits without a matching debit, so the generated test
breaks conservation and the run is ``REPRODUCED``. The guarded twin debits
before crediting, so the test passes and the run is ``FAIL``. Exercised against
the real Aptos CLI installed on this host.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.repro import move as move_mod
from blackheart.repro.lang import LanguageReproSpec, run_language_repro

VULNERABLE = """
module mprobe::token {
    struct Token has drop {
        alice: u64,
        bob: u64,
        total: u64,
    }

    public fun new(): Token {
        Token { alice: 100, bob: 100, total: 200 }
    }

    public fun transfer(token: &mut Token, to: u8, amount: u64) {
        if (to == 0) {
            token.alice = token.alice + amount;
        } else {
            token.bob = token.bob + amount;
        }
    }

    public fun alice(t: &Token): u64 { t.alice }
    public fun bob(t: &Token): u64 { t.bob }
    public fun total(t: &Token): u64 { t.total }
}
"""

GUARDED = """
module mprobe::token {
    struct Token has drop {
        alice: u64,
        bob: u64,
        total: u64,
    }

    public fun new(): Token {
        Token { alice: 100, bob: 100, total: 200 }
    }

    public fun transfer(token: &mut Token, to: u8, amount: u64) {
        if (to == 0) {
            token.bob = token.bob - amount;
            token.alice = token.alice + amount;
        } else {
            token.alice = token.alice - amount;
            token.bob = token.bob + amount;
        }
    }

    public fun alice(t: &Token): u64 { t.alice }
    public fun bob(t: &Token): u64 { t.bob }
    public fun total(t: &Token): u64 { t.total }
}
"""

needs_aptos = pytest.mark.skipif(
    move_mod._aptos() is None, reason="aptos is not installed")


def _spec(path: Path) -> LanguageReproSpec:
    return LanguageReproSpec(
        language="move", source=str(path), class_name="token",
        steps=({"action": "transfer", "args": [0, 1]},))


@needs_aptos
def test_move_vulnerable_is_reproduced(tmp_path: Path):
    path = tmp_path / "token.move"
    path.write_text(VULNERABLE, encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "REPRODUCED", outcome.detail


@needs_aptos
def test_move_guarded_does_not_reproduce(tmp_path: Path):
    path = tmp_path / "token.move"
    path.write_text(GUARDED, encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "FAIL", outcome.detail


def test_move_missing_toolchain_is_unavailable(tmp_path: Path, monkeypatch):
    path = tmp_path / "token.move"
    path.write_text(VULNERABLE, encoding="utf-8")
    monkeypatch.setattr("blackheart.repro.move._aptos", lambda: None)
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "UNAVAILABLE"


def test_move_source_without_module_is_unmodelled(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("blackheart.repro.move._aptos", lambda: "/usr/bin/aptos")
    path = tmp_path / "token.move"
    path.write_text("// not a module\n", encoding="utf-8")
    outcome = run_language_repro(_spec(path))
    assert outcome.status == "UNMODELLED"
